"""Structured JSON report generator for CloudSentry analysis runs."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from cloudsentry.core.models import (
    CorrelatedFinding,
    DetectionAlert,
    RemediationVerification,
    TerraformFinding,
)
from cloudsentry.version import __version__


class JSONReporter:
    """Generates schema-compliant, structured JSON assessment reports."""

    def generate_report(
        self,
        terraform_findings: List[TerraformFinding],
        detection_alerts: List[DetectionAlert],
        correlated_findings: Optional[List[CorrelatedFinding]] = None,
        verifications: Optional[List[RemediationVerification]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Assembles all security evaluation components into a structured dictionary."""
        timestamp = datetime.now(timezone.utc).isoformat()

        # Calculate summary statistics
        tf_by_sev: Dict[str, int] = {}
        for f in terraform_findings:
            tf_by_sev[f.severity.value] = tf_by_sev.get(f.severity.value, 0) + 1

        ct_by_sev: Dict[str, int] = {}
        for a in detection_alerts:
            ct_by_sev[a.severity.value] = ct_by_sev.get(a.severity.value, 0) + 1

        verif_by_status: Dict[str, int] = {}
        if verifications:
            for v in verifications:
                verif_by_status[v.remediation_status.value] = (
                    verif_by_status.get(v.remediation_status.value, 0) + 1
                )

        report = {
            "report_metadata": {
                "tool_name": "CloudSentry",
                "tool_version": __version__,
                "generated_at": timestamp,
                "scope": "Offline Static Infrastructure (HCL) & Audit Log (CloudTrail) Assessment",
                "custom_metadata": metadata or {},
            },
            "summary": {
                "terraform_findings_count": len(terraform_findings),
                "terraform_severity_breakdown": tf_by_sev,
                "cloudtrail_alerts_count": len(detection_alerts),
                "cloudtrail_severity_breakdown": ct_by_sev,
                "remediation_status_breakdown": verif_by_status,
            },
            "terraform_findings": [
                f.model_dump(mode="json") for f in terraform_findings
            ],
            "cloudtrail_alerts": [a.model_dump(mode="json") for a in detection_alerts],
            "correlated_findings": [
                c.model_dump(mode="json") for c in (correlated_findings or [])
            ],
            "remediation_verifications": [
                v.model_dump(mode="json") for v in (verifications or [])
            ],
            "limitations_and_disclaimers": [
                "Analysis performed in an offline sandbox without live AWS API calls.",
                "Terraform evaluations inspect static HCL AST; dynamic external states are not evaluated.",
                "CloudTrail detections are heuristic rules evaluated over provided JSON samples.",
            ],
        }
        return report

    def to_json_string(self, report_dict: Dict[str, Any], indent: int = 2) -> str:
        """Serializes report dictionary into JSON formatted string."""
        return json.dumps(report_dict, indent=indent, default=str)
