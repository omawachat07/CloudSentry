"""Optional local Terraform CLI validator.

Executes 'terraform validate -json' on pre-initialized local project directories.
Does NOT run terraform init, plan, apply, destroy, or make network calls.
"""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List


@dataclass
class TerraformCLIValidationResult:
    is_available: bool
    is_valid: bool = False
    error_count: int = 0
    warning_count: int = 0
    diagnostics: List[Dict[str, Any]] = field(default_factory=list)
    raw_output: str = ""
    status_message: str = ""
    disclaimer: str = (
        "Terraform CLI validation checks syntax and internal consistency against provider schemas; "
        "it does not evaluate security posture or constitute proof that deployed cloud infrastructure is secure."
    )


def validate_terraform_project(
    project_dir: str | Path,
    timeout_seconds: int = 15,
) -> TerraformCLIValidationResult:
    """Runs 'terraform validate -json' in project_dir if terraform binary is present."""
    tf_bin = shutil.which("terraform")
    if not tf_bin:
        return TerraformCLIValidationResult(
            is_available=False,
            status_message="Terraform CLI ('terraform') is not installed or not found in system PATH. Static security analysis remains fully operational.",
        )

    p_dir = Path(project_dir).resolve()
    if not p_dir.is_dir():
        return TerraformCLIValidationResult(
            is_available=True,
            status_message=f"Directory '{project_dir}' not found.",
        )

    try:
        proc = subprocess.run(
            [tf_bin, "validate", "-json"],
            cwd=str(p_dir),
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return TerraformCLIValidationResult(
            is_available=True,
            status_message=f"Terraform validation timed out after {timeout_seconds} seconds.",
        )
    except Exception as e:
        return TerraformCLIValidationResult(
            is_available=True,
            status_message=f"Failed to execute terraform validate: {e}",
        )

    raw_stdout = proc.stdout.strip()
    try:
        val_data = json.loads(raw_stdout) if raw_stdout else {}
    except json.JSONDecodeError:
        val_data = {}

    is_valid = bool(val_data.get("valid", False))
    error_count = int(val_data.get("error_count", 0))
    warning_count = int(val_data.get("warning_count", 0))
    diagnostics = val_data.get("diagnostics", [])

    msg = (
        "Terraform configuration syntax is valid."
        if is_valid
        else f"Terraform reported {error_count} error(s) and {warning_count} warning(s)."
    )
    if (
        not is_valid
        and "initialization required" in (proc.stderr + proc.stdout).lower()
    ):
        msg += " (Project may require local 'terraform init' before schema validation can run)."

    return TerraformCLIValidationResult(
        is_available=True,
        is_valid=is_valid,
        error_count=error_count,
        warning_count=warning_count,
        diagnostics=diagnostics,
        raw_output=raw_stdout or proc.stderr,
        status_message=msg,
    )
