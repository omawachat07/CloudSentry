"""Safe archive extraction with strict path traversal, symlink, and zip-bomb protection."""

from __future__ import annotations

import io
import os
import re
import stat
import zipfile
from pathlib import Path
from typing import List, Union

from cloudsentry.core.exceptions import CloudSentryError


class ArchiveSecurityError(CloudSentryError):
    """Raised when an uploaded archive fails security validation."""

    pass


MAX_FILES_DEFAULT = 500
MAX_TOTAL_BYTES_DEFAULT = 50 * 1024 * 1024  # 50 MB
MAX_SINGLE_FILE_BYTES_DEFAULT = 10 * 1024 * 1024  # 10 MB
MAX_COMPRESSION_RATIO = 100.0  # Threshold for decompression bomb detection


def safe_extract_zip(
    zip_source: Union[str, Path, bytes, io.BytesIO],
    destination_dir: Union[str, Path],
    max_files: int = MAX_FILES_DEFAULT,
    max_total_bytes: int = MAX_TOTAL_BYTES_DEFAULT,
    max_single_file_bytes: int = MAX_SINGLE_FILE_BYTES_DEFAULT,
) -> List[Path]:
    """Safely extracts a ZIP archive into destination_dir with path traversal and size limits."""
    dest_path = Path(destination_dir).resolve()
    dest_path.mkdir(parents=True, exist_ok=True)

    if isinstance(zip_source, (str, Path)):
        zf = zipfile.ZipFile(str(zip_source), "r")
    elif isinstance(zip_source, bytes):
        zf = zipfile.ZipFile(io.BytesIO(zip_source), "r")
    else:
        zf = zipfile.ZipFile(zip_source, "r")

    extracted_files: List[Path] = []
    total_uncompressed_bytes = 0

    with zf:
        infolist = zf.infolist()
        if len(infolist) > max_files:
            raise ArchiveSecurityError(
                f"Archive contains too many files ({len(infolist)} > {max_files} limit)."
            )

        for member in infolist:
            # Check for symlink entries
            mode = member.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise ArchiveSecurityError(
                    f"Symlink entries are forbidden in archive: '{member.filename}'"
                )

            # Check for directory traversal, drive letters, and null bytes
            norm_name = os.path.normpath(member.filename)
            if (
                "\0" in member.filename
                or norm_name.startswith("..")
                or os.path.isabs(norm_name)
                or ":\\" in norm_name
                or member.filename.startswith(("/", "\\"))
                or bool(re.search(r"^[a-zA-Z]:", member.filename))
            ):
                raise ArchiveSecurityError(
                    f"Path traversal detected in archive member: '{member.filename}'"
                )

            # Prevent zip-bomb size attacks
            if member.file_size > max_single_file_bytes:
                raise ArchiveSecurityError(
                    f"Archive member '{member.filename}' exceeds single-file limit ({member.file_size} > {max_single_file_bytes} bytes)."
                )

            # Check compression ratio for decompression bomb
            if member.compress_size > 0:
                ratio = member.file_size / member.compress_size
                if ratio > MAX_COMPRESSION_RATIO and member.file_size > 1024 * 1024:
                    raise ArchiveSecurityError(
                        f"Decompression bomb detected: Suspicious compression ratio ({ratio:.1f}:1) for '{member.filename}'"
                    )

            total_uncompressed_bytes += member.file_size
            if total_uncompressed_bytes > max_total_bytes:
                raise ArchiveSecurityError(
                    f"Total uncompressed archive size exceeds limit ({total_uncompressed_bytes} > {max_total_bytes} bytes)."
                )

            target_file = (dest_path / norm_name).resolve()
            # Double-check that target_file is strictly within dest_path
            try:
                target_file.relative_to(dest_path)
            except ValueError:
                raise ArchiveSecurityError(
                    f"Path traversal detected: '{member.filename}' escapes target directory."
                )

            if member.is_dir():
                target_file.mkdir(parents=True, exist_ok=True)
                continue

            target_file.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(member) as src, open(target_file, "wb") as dst:
                chunk_size = 64 * 1024
                bytes_copied = 0
                while True:
                    chunk = src.read(chunk_size)
                    if not chunk:
                        break
                    bytes_copied += len(chunk)
                    if bytes_copied > max_single_file_bytes:
                        raise ArchiveSecurityError(
                            f"Decompression size violation on '{member.filename}'."
                        )
                    dst.write(chunk)

            extracted_files.append(target_file)

    return extracted_files
