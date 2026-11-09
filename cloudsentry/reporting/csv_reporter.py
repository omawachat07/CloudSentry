"""CSV findings reporter for exporting CloudSentry findings into spreadsheet/BI formats."""

from __future__ import annotations

import csv
import io
from typing import Any, Dict, List, Union

from cloudsentry.core.models import TerraformFinding


def sanitize_csv_cell(val: Any) -> Any:
    """Escapes leading formula execution characters to prevent spreadsheet CSV injection."""
    if val is None:
        return ""
    s = str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


class CSVReporter:
    """Generates standard CSV exports for findings and lifecycle tracking."""

    @staticmethod
    def generate_findings_csv(
        findings: List[Union[TerraformFinding, Dict[str, Any]]],
    ) -> str:
        """Exports findings to CSV string with formula injection protection."""
        output = io.StringIO()
        writer = csv.writer(output)

        headers = [
            "Fingerprint",
            "Rule ID",
            "Rule Name",
            "Severity",
            "Category",
            "Affected Resource",
            "Source File",
            "Line Start",
            "Line End",
            "Status",
            "Evidence",
            "Remediation",
        ]
        writer.writerow(headers)

        for f in findings:
            if isinstance(f, dict):
                raw_row = [
                    f.get("fingerprint", ""),
                    f.get("rule_id", ""),
                    f.get("rule_name", ""),
                    f.get("severity", ""),
                    f.get("category", ""),
                    f.get("resource_address") or f.get("affected_resource", ""),
                    f.get("source_file", ""),
                    f.get("line_start", ""),
                    f.get("line_end", ""),
                    f.get("status", "OPEN"),
                    f.get("evidence_text", ""),
                    f.get("recommended_remediation") or f.get("remediation", ""),
                ]
            else:
                raw_row = [
                    getattr(f, "fingerprint", ""),
                    f.rule_id,
                    f.rule_name,
                    f.severity.value,
                    f.category.value,
                    f.affected_resource,
                    f.source_file,
                    f.line_start or "",
                    f.line_end or "",
                    f.status.value if hasattr(f.status, "value") else str(f.status),
                    f.evidence_text,
                    f.recommended_remediation,
                ]
            writer.writerow([sanitize_csv_cell(cell) for cell in raw_row])

        return output.getvalue()
