"""Logging and monitoring security rules for Terraform."""
from __future__ import annotations

from typing import Any, Dict, List, Optional

from cloudsentry.core.models import (
    Confidence,
    EvaluationStatus,
    FindingCategory,
    Severity,
    TerraformFinding,
)
from cloudsentry.terraform.parser import ParsedResource
from cloudsentry.terraform.rules.base import TerraformRule


class CloudTrailLoggingDisabledRule(TerraformRule):
    """Detects CloudTrail trails with logging explicitly disabled."""
    rule_id = "CS-TF-LOG-001"
    name = "CloudTrail Logging Disabled"
    description = "AWS CloudTrail resource has `enable_logging = false`, leaving the account unmonitored."
    severity = Severity.CRITICAL
    category = FindingCategory.LOGGING
    security_impact = (
        "Security teams will have zero audit visibility into AWS API calls, user actions, "
        "or potential security compromises."
    )
    recommended_remediation = (
        "Set `enable_logging = true` on the `aws_cloudtrail` resource."
    )
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (3.1)",
        "NIST 800-53 AU-2 Event Logging",
        "MITRE ATT&CK T1562.001 Impair Defenses: Disable Cloud Logs",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        if resource.resource_type != "aws_cloudtrail":
            return None

        enable_logging = resource.attributes.get("enable_logging")
        if enable_logging is False or str(enable_logging).lower() == "false":
            return self.create_finding(
                resource=resource,
                evidence={"enable_logging": enable_logging},
                evidence_text="CloudTrail attribute 'enable_logging' is explicitly set to false.",
                severity=Severity.CRITICAL,
                status=EvaluationStatus.CONFIRMED,
            )
        return None


class CloudTrailMissingKMSEncryptionRule(TerraformRule):
    """Detects CloudTrail trails not encrypted with an AWS KMS Customer Managed Key."""
    rule_id = "CS-TF-LOG-002"
    name = "CloudTrail Log Files Not Encrypted with KMS CMK"
    description = "CloudTrail trail does not specify `kms_key_id`, relying only on default S3 server encryption."
    severity = Severity.MEDIUM
    category = FindingCategory.LOGGING
    security_impact = (
        "Without KMS CMK encryption, dual-layer access control and key rotation policies cannot be enforced on audit logs."
    )
    recommended_remediation = (
        "Configure `kms_key_id` referencing a KMS Customer Managed Key on the `aws_cloudtrail` resource."
    )
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (3.7)",
        "NIST 800-53 SC-13 Cryptographic Protection",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        if resource.resource_type != "aws_cloudtrail":
            return None

        kms_key = resource.attributes.get("kms_key_id")
        if not kms_key:
            return self.create_finding(
                resource=resource,
                evidence={"kms_key_id": None},
                evidence_text="CloudTrail resource is missing 'kms_key_id' parameter.",
                severity=Severity.MEDIUM,
                status=EvaluationStatus.CONFIRMED,
            )
        return None


class CloudTrailNotMultiRegionRule(TerraformRule):
    """Detects CloudTrail trails not configured across all AWS regions."""
    rule_id = "CS-TF-LOG-003"
    name = "CloudTrail Multi-Region Logging Disabled"
    description = "CloudTrail is restricted to a single region, allowing unmonitored activity in other regions."
    severity = Severity.HIGH
    category = FindingCategory.LOGGING
    security_impact = (
        "Attackers can operate undetected in non-default AWS regions where logging is inactive."
    )
    recommended_remediation = (
        "Set `is_multi_region_trail = true` on the `aws_cloudtrail` resource."
    )
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (3.1)",
        "NIST 800-53 AU-3 Content of Audit Records",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        if resource.resource_type != "aws_cloudtrail":
            return None

        multi_region = resource.attributes.get("is_multi_region_trail")
        if multi_region is False or str(multi_region).lower() == "false":
            return self.create_finding(
                resource=resource,
                evidence={"is_multi_region_trail": multi_region},
                evidence_text="CloudTrail attribute 'is_multi_region_trail' is set to false.",
                severity=Severity.HIGH,
                status=EvaluationStatus.CONFIRMED,
            )
        return None
