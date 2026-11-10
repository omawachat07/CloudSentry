"""Tests verifying safe archive extraction, zip-slip defense, symlink rejection, and decompression bomb prevention."""

import io
import stat
import zipfile

import pytest

from cloudsentry.core.archive import (
    ArchiveSecurityError,
    safe_extract_zip,
)


def test_safe_extract_valid_archive(tmp_path):
    """A well-formed zip archive extracts normally."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("modules/s3/main.tf", 'resource "aws_s3_bucket" "b" {}')
        zf.writestr("modules/s3/variables.tf", 'variable "name" {}')
    buf.seek(0)

    dest = tmp_path / "extracted"
    files = safe_extract_zip(buf.getvalue(), dest)
    assert len(files) == 2
    assert all(f.exists() for f in files)
    assert (dest / "modules" / "s3" / "main.tf").exists()


def test_safe_extract_rejects_relative_zip_slip(tmp_path):
    """Zip slip with relative parent traversal ('../evil.tf') must be blocked."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("../../etc/passwd", "root:x:0:0::/root:/bin/bash")
    buf.seek(0)

    dest = tmp_path / "dest"
    with pytest.raises(ArchiveSecurityError, match="Path traversal"):
        safe_extract_zip(buf.getvalue(), dest)


def test_safe_extract_rejects_absolute_path_traversal(tmp_path):
    """Members with absolute root or Windows backslash paths must be blocked."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("/root/hidden.tf", 'resource "test" {}')
    buf.seek(0)

    dest = tmp_path / "dest"
    with pytest.raises(ArchiveSecurityError, match="Path traversal"):
        safe_extract_zip(buf.getvalue(), dest)


def test_safe_extract_rejects_windows_drive_letter(tmp_path):
    """Members specifying Windows drive letters ('C:payload.tf') must be blocked."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("C:system.tf", "malicious payload")
    buf.seek(0)

    dest = tmp_path / "dest"
    with pytest.raises(ArchiveSecurityError, match="Path traversal"):
        safe_extract_zip(buf.getvalue(), dest)


def test_safe_extract_rejects_null_byte_in_filename(tmp_path, monkeypatch):
    """Crafted archive members containing null bytes in filename must be blocked."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("valid.tf", "dangerous")
    buf.seek(0)

    orig_infolist = zipfile.ZipFile.infolist

    def mock_infolist(self):
        members = orig_infolist(self)
        for m in members:
            m.filename = "valid.tf\0.exe"
        return members

    monkeypatch.setattr(zipfile.ZipFile, "infolist", mock_infolist)
    dest = tmp_path / "dest"
    with pytest.raises(ArchiveSecurityError, match="Path traversal"):
        safe_extract_zip(buf.getvalue(), dest)


def test_safe_extract_rejects_symlink_member(tmp_path):
    """Archives containing symlinks must be rejected to prevent arbitrary filesystem reads."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        # Create a ZipInfo member marked as a symbolic link
        zinfo = zipfile.ZipInfo("symlink_to_hosts")
        zinfo.create_system = 3  # Unix system
        # Set Unix file type to S_IFLNK (symlink) with standard 0o777 permissions
        zinfo.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(zinfo, "/etc/hosts")
    buf.seek(0)

    dest = tmp_path / "dest"
    with pytest.raises(ArchiveSecurityError, match="Symlink entries are forbidden"):
        safe_extract_zip(buf.getvalue(), dest)


def test_safe_extract_rejects_file_count_limit_exceeded(tmp_path):
    """Archive exceeding max_files limit must be rejected."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i in range(15):
            zf.writestr(f"file_{i}.tf", "content")
    buf.seek(0)

    dest = tmp_path / "dest"
    with pytest.raises(ArchiveSecurityError, match="too many files"):
        safe_extract_zip(buf.getvalue(), dest, max_files=10)


def test_safe_extract_rejects_single_file_size_exceeded(tmp_path):
    """Archive containing an individual file exceeding size threshold must be rejected."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        # 2 MB uncompressed
        zf.writestr("huge.tf", "X" * (2 * 1024 * 1024))
    buf.seek(0)

    dest = tmp_path / "dest"
    # Pass 1 MB max single file
    with pytest.raises(ArchiveSecurityError, match="exceeds single-file limit"):
        safe_extract_zip(buf.getvalue(), dest, max_single_file_bytes=1024 * 1024)


def test_safe_extract_rejects_aggregate_size_exceeded(tmp_path):
    """Archive exceeding total uncompressed size limit must be rejected."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        for i in range(5):
            zf.writestr(f"part_{i}.tf", "Y" * (500 * 1024))
    buf.seek(0)

    dest = tmp_path / "dest"
    # 5 * 500KB = 2.5MB; set max total to 2MB
    with pytest.raises(
        ArchiveSecurityError, match="Total uncompressed archive size exceeds limit"
    ):
        safe_extract_zip(buf.getvalue(), dest, max_total_bytes=2 * 1024 * 1024)


def test_safe_extract_rejects_high_ratio_decompression_bomb(tmp_path):
    """Decompression bomb with suspicious compression ratio must be rejected."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        # Repeating zeros compress extremely well (> 100:1)
        zf.writestr("bomb.tf", b"0" * (5 * 1024 * 1024))
    buf.seek(0)

    dest = tmp_path / "dest"
    with pytest.raises(ArchiveSecurityError, match="Decompression bomb detected"):
        safe_extract_zip(buf.getvalue(), dest)
