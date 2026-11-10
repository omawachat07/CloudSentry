"""Core exceptions for CloudSentry."""

from __future__ import annotations

from typing import Optional


class CloudSentryError(Exception):
    """Base exception for all CloudSentry errors."""

    pass


class TerraformParseError(CloudSentryError):
    """Raised when Terraform/HCL parsing fails."""

    def __init__(
        self,
        message: str,
        line: Optional[int] = None,
        column: Optional[int] = None,
        source_file: Optional[str] = None,
    ):
        super().__init__(message)
        self.line = line
        self.column = column
        self.source_file = source_file


class CloudTrailParseError(CloudSentryError):
    """Raised when CloudTrail JSON parsing fails."""

    def __init__(
        self,
        message: str,
        source_file: Optional[str] = None,
        line: Optional[int] = None,
    ):
        super().__init__(message)
        self.source_file = source_file
        self.line = line


class VerificationError(CloudSentryError):
    """Raised when remediation verification fails."""

    pass


class BaselineConfigError(CloudSentryError):
    """Raised when baseline profile format is invalid."""

    pass


class UploadSecurityError(CloudSentryError):
    """Raised when an uploaded file violates security constraints or limits."""

    pass
