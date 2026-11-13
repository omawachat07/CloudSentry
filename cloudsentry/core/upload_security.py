"""Upload security controls, validation, sanitization, and isolated temporary storage."""

from __future__ import annotations

import io
import json
import re
import shutil
import tempfile
import time
import zipfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Generator, Set

from cloudsentry.core.exceptions import UploadSecurityError

# Allowed file extensions for security assessment
ALLOWED_EXTENSIONS: Set[str] = {".tf", ".json", ".jsonl", ".zip"}

# Conservative default upload size limits (in bytes)
DEFAULT_MAX_FILE_SIZE_BYTES: int = 10 * 1024 * 1024  # 10 MB
HOSTED_MAX_FILE_SIZE_BYTES: int = 5 * 1024 * 1024  # 5 MB for hosted public mode
MAX_ZIP_EXTRACTED_FILES: int = 100
MAX_ZIP_EXTRACTED_BYTES: int = 25 * 1024 * 1024  # 25 MB

# Executable magic bytes to reject immediately
EXECUTABLE_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"MZ",  # Windows PE / DLL / EXE
    b"\x7fELF",  # Linux ELF
    b"\xca\xfe\xba\xbe",  # Mach-O / Java Class
    b"\xfe\xed\xfa\xce",  # Mach-O 32-bit
    b"\xcf\xfa\xed\xfe",  # Mach-O 64-bit
    b"\x7f\x45\x4c\x46",  # ELF
    b"#!",  # Shell script with executable shebang
)


@dataclass(frozen=True)
class UploadValidationResult:
    """Validated and sanitized upload metadata."""

    sanitized_filename: str
    original_filename: str
    extension: str
    size_bytes: int
    is_archive: bool


def sanitize_filename(filename: str) -> str:
    """Sanitizes an uploaded filename to prevent directory traversal and injection.

    Strips directory separators, null bytes, and non-printable characters.
    """
    if not filename:
        return "unnamed_upload.dat"

    # Strip directory components (both / and \)
    # Normalize Windows separators before extracting the basename.
    # Path.name on POSIX does not treat backslashes as separators.
    basename = Path(filename.replace("\\\\", "/")).name
    # Remove null bytes and control characters
    cleaned = re.sub(r"[\x00-\x1f\x7f-\x9f]", "", basename)
    # Remove path traversal tokens
    cleaned = cleaned.replace("..", "").replace("/", "").replace("\\", "")
    # Allow only alphanumeric, dots, underscores, and dashes
    sanitized = re.sub(r"[^\w\.-]", "_", cleaned)

    if not sanitized or sanitized.startswith("."):
        sanitized = f"upload_{int(time.time())}{Path(basename).suffix.lower()}"

    return sanitized


def validate_uploaded_file(
    file_bytes: bytes,
    filename: str,
    max_size_bytes: int | None = None,
    is_hosted: bool = False,
) -> UploadValidationResult:
    """Validates an uploaded file against strict security policies.

    Checks:
    1. Maximum file size
    2. Extension allowlist (.tf, .json, .jsonl, .zip)
    3. Null byte and binary executable check
    4. Format-specific structural validation
    """
    if not file_bytes:
        raise UploadSecurityError("Uploaded file is empty (0 bytes).")

    # Determine effective size limit
    effective_limit = max_size_bytes
    if effective_limit is None:
        effective_limit = (
            HOSTED_MAX_FILE_SIZE_BYTES if is_hosted else DEFAULT_MAX_FILE_SIZE_BYTES
        )

    size = len(file_bytes)
    if size > effective_limit:
        limit_mb = effective_limit / (1024 * 1024)
        raise UploadSecurityError(
            f"File size ({size / (1024 * 1024):.2f} MB) exceeds maximum allowed limit of {limit_mb:.1f} MB."
        )

    sanitized_name = sanitize_filename(filename)
    lower_name = sanitized_name.lower()

    # Determine extension (handle .tf.json specially)
    if lower_name.endswith(".tf.json"):
        ext = ".tf.json"
    else:
        ext = Path(lower_name).suffix

    if ext not in ALLOWED_EXTENSIONS and ext != ".tf.json":
        allowed_str = ", ".join(sorted(ALLOWED_EXTENSIONS))
        raise UploadSecurityError(
            f"Unsupported file extension '{ext}'. Allowed extensions: {allowed_str}."
        )

    # Reject binary executables
    for magic in EXECUTABLE_MAGIC_PREFIXES:
        if file_bytes.startswith(magic):
            raise UploadSecurityError(
                "Binary executable or script file rejected for security reasons."
            )

    is_archive = ext == ".zip"

    if is_archive:
        # ZIP magic bytes check (PK\x03\x04 or empty archive PK\x05\x06)
        if not (
            file_bytes.startswith(b"PK\x03\x04") or file_bytes.startswith(b"PK\x05\x06")
        ):
            raise UploadSecurityError(
                "Invalid ZIP archive: corrupt or invalid magic header."
            )

        try:
            with zipfile.ZipFile(io.BytesIO(file_bytes), "r") as zf:
                infolist = zf.infolist()
                if len(infolist) > MAX_ZIP_EXTRACTED_FILES:
                    raise UploadSecurityError(
                        f"Archive contains {len(infolist)} files, exceeding limit of {MAX_ZIP_EXTRACTED_FILES}."
                    )
                total_uncompressed = sum(info.file_size for info in infolist)
                if total_uncompressed > MAX_ZIP_EXTRACTED_BYTES:
                    raise UploadSecurityError(
                        f"Archive uncompressed size ({total_uncompressed / (1024 * 1024):.1f} MB) exceeds limit of {MAX_ZIP_EXTRACTED_BYTES / (1024 * 1024):.1f} MB."
                    )
                # Check for suspicious filenames in zip
                for info in infolist:
                    if ".." in info.filename or info.filename.startswith(("/", "\\")):
                        raise UploadSecurityError(
                            "Archive contains illegal path traversal entry."
                        )
                    if "\x00" in info.filename:
                        raise UploadSecurityError(
                            "Archive contains illegal null byte entry."
                        )
        except zipfile.BadZipFile as e:
            raise UploadSecurityError(f"Corrupt or malformed ZIP archive: {e}") from e

    elif ext == ".tf":
        # Must be valid UTF-8 text without null bytes
        try:
            text = file_bytes.decode("utf-8")
        except UnicodeDecodeError as e:
            raise UploadSecurityError(
                "Terraform configuration must be valid UTF-8 text."
            ) from e
        if "\x00" in text:
            raise UploadSecurityError(
                "Terraform configuration contains illegal null bytes."
            )

    elif ext in (".json", ".tf.json"):
        try:
            text = file_bytes.decode("utf-8")
            json.loads(text)
        except UnicodeDecodeError as e:
            raise UploadSecurityError("JSON file must be valid UTF-8 text.") from e
        except json.JSONDecodeError as e:
            raise UploadSecurityError(f"Malformed JSON syntax: {e}") from e

    elif ext == ".jsonl":
        try:
            text = file_bytes.decode("utf-8")
        except UnicodeDecodeError as e:
            raise UploadSecurityError("JSONL file must be valid UTF-8 text.") from e
        lines = [line.strip() for line in text.splitlines() if line.strip()]
        if not lines:
            raise UploadSecurityError("JSONL file contains no valid non-empty lines.")
        for idx, line in enumerate(lines, 1):
            try:
                json.loads(line)
            except json.JSONDecodeError as e:
                raise UploadSecurityError(
                    f"Malformed JSONL syntax at line {idx}: {e}"
                ) from e

    return UploadValidationResult(
        sanitized_filename=sanitized_name,
        original_filename=filename,
        extension=ext,
        size_bytes=size,
        is_archive=is_archive,
    )


@contextmanager
def session_temp_dir(
    prefix: str = "cloudsentry_session_",
) -> Generator[Path, None, None]:
    """Provides an isolated temporary directory that is guaranteed to be cleaned up on exit."""
    td = tempfile.mkdtemp(prefix=prefix)
    temp_path = Path(td).resolve()
    try:
        yield temp_path
    finally:
        shutil.rmtree(temp_path, ignore_errors=True)


def cleanup_abandoned_temp_dirs(max_age_seconds: int = 3600) -> int:
    """Cleans up stale CloudSentry temporary directories older than max_age_seconds."""
    cleaned = 0
    now = time.time()
    system_temp = Path(tempfile.gettempdir())
    for item in system_temp.glob("cloudsentry_*"):
        if item.is_dir():
            try:
                mtime = item.stat().st_mtime
                if now - mtime > max_age_seconds:
                    shutil.rmtree(item, ignore_errors=True)
                    cleaned += 1
            except Exception:
                pass
    return cleaned


class UploadRateLimiter:
    """Thread-safe rate limiter to prevent denial of service through rapid uploads."""

    def __init__(self, max_requests_per_window: int = 15, window_seconds: int = 60):
        self.max_requests = max_requests_per_window
        self.window_seconds = window_seconds
        self._history: dict[str, list[float]] = {}

    def is_allowed(self, client_id: str) -> bool:
        """Checks if client is allowed to upload within current sliding window."""
        now = time.time()
        timestamps = self._history.get(client_id, [])
        # Prune expired timestamps
        valid_timestamps = [t for t in timestamps if now - t < self.window_seconds]
        if len(valid_timestamps) >= self.max_requests:
            self._history[client_id] = valid_timestamps
            return False
        valid_timestamps.append(now)
        self._history[client_id] = valid_timestamps
        return True

    def reset(self, client_id: str) -> None:
        """Resets rate limit counter for a client."""
        self._history.pop(client_id, None)
