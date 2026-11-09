"""Remediation and verification engine comparing before-and-after Terraform security postures."""

from __future__ import annotations

import difflib
import hashlib
from datetime import datetime, timezone
from typing import Dict, List, Optional, Tuple

from cloudsentry.core.models import (
    EvaluationStatus,
    RemediationVerification,
    TerraformFinding,
    VerificationStatus,
)
from cloudsentry.terraform.engine import TerraformEngine


class RemediationVerifier:
    """Verifies whether proposed or applied Terraform fixes resolve specific security findings."""

    def __init__(self, engine: Optional[TerraformEngine] = None):
        self.engine = engine or TerraformEngine()

    def generate_diff(
        self,
        original_text: str,
        remediated_text: str,
        original_name: str = "vulnerable.tf",
        remediated_name: str = "remediated.tf",
    ) -> str:
        """Computes a unified diff between original and remediated HCL configs."""
        diff_lines = list(
            difflib.unified_diff(
                original_text.splitlines(keepends=True),
                remediated_text.splitlines(keepends=True),
                fromfile=original_name,
                tofile=remediated_name,
            )
        )
        return "".join(diff_lines)

    def verify_configurations(
        self,
        original_content: str,
        remediated_content: str,
        original_file_name: str = "vulnerable.tf",
        remediated_file_name: str = "remediated.tf",
    ) -> Tuple[List[RemediationVerification], List[TerraformFinding], str]:
        """Analyzes original vs remediated configs and returns verifications, new findings, and diff."""
        # 1. Evaluate original configuration
        original_findings = self.engine.analyze_content(
            original_content, source_file=original_file_name
        )

        # 2. Evaluate remediated configuration using the exact same engine
        remediated_findings = self.engine.analyze_content(
            remediated_content, source_file=remediated_file_name
        )

        # 3. Compute unified diff
        diff_text = self.generate_diff(
            original_content,
            remediated_content,
            original_file_name,
            remediated_file_name,
        )

        # 4. Compare findings
        verifications = self.compare_findings(
            original_findings, remediated_findings, diff_text
        )
        return verifications, remediated_findings, diff_text

    def compare_findings(
        self,
        original_findings: List[TerraformFinding],
        remediated_findings: List[TerraformFinding],
        diff_summary: Optional[str] = None,
    ) -> List[RemediationVerification]:
        """Compares finding sets and determines resolution status for each original finding."""
        # Map remediated findings by (rule_id, resource_address)
        remediated_map: Dict[Tuple[str, str], TerraformFinding] = {
            (rf.rule_id, rf.affected_resource): rf for rf in remediated_findings
        }

        # Group remediated findings by affected_resource to detect partial remediation
        remediated_by_resource: Dict[str, List[TerraformFinding]] = {}
        for rf in remediated_findings:
            remediated_by_resource.setdefault(rf.affected_resource, []).append(rf)

        verifications: List[RemediationVerification] = []

        for orig in original_findings:
            key = (orig.rule_id, orig.affected_resource)
            raw_fp = hashlib.sha256(
                f"{orig.rule_id.strip()}::{orig.affected_resource.strip()}".encode(
                    "utf-8"
                )
            ).hexdigest()[:16]

            if key in remediated_map:
                rf = remediated_map[key]
                if rf.status == EvaluationStatus.UNKNOWN:
                    status = VerificationStatus.UNKNOWN
                    explanation = f"Finding remains unresolved: {rf.evidence_text}"
                else:
                    status = VerificationStatus.STILL_PRESENT
                    explanation = f"Finding is still triggered by the remediated configuration ({orig.rule_id})."
                rem_finding = rf
            else:
                # Targeted rule_id is not present in remediated config!
                # Check if resource still has other findings
                remaining_for_resource = remediated_by_resource.get(
                    orig.affected_resource, []
                )
                if remaining_for_resource:
                    status = VerificationStatus.PARTIALLY_REMEDIATED
                    rem_ids = ", ".join(f.rule_id for f in remaining_for_resource)
                    explanation = f"Targeted weakness ({orig.rule_id}) is resolved, but resource still has active findings: {rem_ids}."
                else:
                    status = VerificationStatus.FIXED
                    explanation = f"Verified: {orig.rule_name} is completely resolved in the remediated configuration."
                rem_finding = None

            verifications.append(
                RemediationVerification(
                    rule_id=orig.rule_id,
                    rule_name=orig.rule_name,
                    resource_address=orig.affected_resource,
                    original_severity=orig.severity,
                    remediation_status=status,
                    explanation=explanation,
                    original_finding=orig,
                    remediated_finding=rem_finding,
                    diff_summary=diff_summary,
                    fingerprint=raw_fp,
                    verified_at=datetime.now(timezone.utc),
                )
            )

        # Check for introduced regressions (findings in remediated that were not in original)
        original_keys = {(of.rule_id, of.affected_resource) for of in original_findings}
        for rf in remediated_findings:
            key = (rf.rule_id, rf.affected_resource)
            if key not in original_keys:
                reg_fp = hashlib.sha256(
                    f"{rf.rule_id.strip()}::{rf.affected_resource.strip()}".encode(
                        "utf-8"
                    )
                ).hexdigest()[:16]
                verifications.append(
                    RemediationVerification(
                        rule_id=rf.rule_id,
                        rule_name=rf.rule_name,
                        resource_address=rf.affected_resource,
                        original_severity=rf.severity,
                        remediation_status=VerificationStatus.REGRESSION_DETECTED,
                        explanation=f"Security regression detected: New finding '{rf.rule_id}' introduced on '{rf.affected_resource}'.",
                        original_finding=rf,
                        remediated_finding=rf,
                        diff_summary=diff_summary,
                        fingerprint=reg_fp,
                        verified_at=datetime.now(timezone.utc),
                    )
                )

        return verifications
