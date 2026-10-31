"""Storage security rules for AWS S3 Terraform configurations."""
from __future__ import annotations

import json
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


class S3PublicACLRule(TerraformRule):
    """Detects S3 buckets configured with public ACLs."""
    rule_id = "CS-TF-S3-001"
    name = "S3 Bucket Has Public ACL"
    description = "S3 bucket is configured with a public-read or public-read-write ACL, exposing objects to the internet."
    severity = Severity.HIGH
    category = FindingCategory.STORAGE
    security_impact = (
        "Unauthorized external users can list, read, or overwrite sensitive data stored within the S3 bucket."
    )
    recommended_remediation = (
        "Set `acl = \"private\"` or remove public ACL grants, and enable S3 Public Access Block."
    )
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (2.1.5)",
        "AWS Well-Architected Security Pillar - Data Protection",
        "MITRE ATT&CK Cloud Matrix - T1530 Data from Cloud Storage Object",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        if resource.resource_type == "aws_s3_bucket":
            acl = resource.attributes.get("acl")
            if acl is not None:
                if isinstance(acl, str) and "${" in acl:
                    return self.create_finding(
                        resource=resource,
                        evidence={"acl_expression": acl},
                        evidence_text=f"ACL value is an unresolved variable or expression: {acl}",
                        severity=Severity.MEDIUM,
                        status=EvaluationStatus.UNKNOWN,
                        custom_explanation="ACL value is dynamic or unresolved; verification required.",
                    )
                if acl in ["public-read", "public-read-write", "website"]:
                    return self.create_finding(
                        resource=resource,
                        evidence={"acl": acl, "bucket": resource.attributes.get("bucket")},
                        evidence_text=f"Direct S3 bucket acl attribute is set to '{acl}'.",
                        severity=Severity.HIGH,
                        status=EvaluationStatus.CONFIRMED,
                    )

        if resource.resource_type == "aws_s3_bucket_acl":
            acl = resource.attributes.get("acl")
            if acl is not None:
                if isinstance(acl, str) and "${" in acl:
                    return self.create_finding(
                        resource=resource,
                        evidence={"acl_expression": acl},
                        evidence_text=f"ACL value in aws_s3_bucket_acl is an unresolved expression: {acl}",
                        severity=Severity.MEDIUM,
                        status=EvaluationStatus.UNKNOWN,
                    )
                if acl in ["public-read", "public-read-write"]:
                    return self.create_finding(
                        resource=resource,
                        evidence={"acl": acl},
                        evidence_text=f"Standalone aws_s3_bucket_acl has acl set to '{acl}'.",
                        severity=Severity.HIGH,
                        status=EvaluationStatus.CONFIRMED,
                    )
        return None


class S3MissingEncryptionRule(TerraformRule):
    """Detects S3 buckets without server-side encryption enabled."""
    rule_id = "CS-TF-S3-002"
    name = "S3 Bucket Server-Side Encryption Missing or Disabled"
    description = "S3 bucket lacks default server-side encryption configuration (AES256 or AWS KMS)."
    severity = Severity.HIGH
    category = FindingCategory.STORAGE
    security_impact = (
        "Stored objects are not encrypted at rest. If storage media or snapshot backups are compromised, "
        "plaintext data may be exposed."
    )
    recommended_remediation = (
        "Add an `aws_s3_bucket_server_side_encryption_configuration` resource or define "
        "`server_side_encryption_configuration` block with `apply_server_side_encryption_by_default`."
    )
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (2.1.1)",
        "NIST 800-53 SC-13 Cryptographic Protection",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        if resource.resource_type != "aws_s3_bucket":
            return None

        # Check inline block in aws_s3_bucket
        inline_enc = resource.attributes.get("server_side_encryption_configuration")
        if inline_enc:
            return None

        # Check separate aws_s3_bucket_server_side_encryption_configuration resource
        for other in all_resources:
            if other.resource_type == "aws_s3_bucket_server_side_encryption_configuration":
                target_bucket = str(other.attributes.get("bucket", ""))
                if (
                    target_bucket == resource.resource_name
                    or resource.resource_name in target_bucket
                    or target_bucket == resource.attributes.get("bucket", "")
                ):
                    return None

        return self.create_finding(
            resource=resource,
            evidence={"encryption_configured": False},
            evidence_text="No inline or associated aws_s3_bucket_server_side_encryption_configuration found.",
            severity=Severity.HIGH,
            status=EvaluationStatus.CONFIRMED,
        )


class S3MissingVersioningRule(TerraformRule):
    """Detects S3 buckets without versioning enabled."""
    rule_id = "CS-TF-S3-003"
    name = "S3 Bucket Versioning Disabled or Missing"
    description = "S3 bucket does not have object versioning enabled, risking accidental deletion or tampering."
    severity = Severity.MEDIUM
    category = FindingCategory.STORAGE
    security_impact = (
        "Lack of versioning impairs recovery from accidental object deletion or ransomware overwriting."
    )
    recommended_remediation = (
        "Enable versioning via `aws_s3_bucket_versioning` resource with `status = \"Enabled\"` "
        "or inline `versioning { enabled = true }`."
    )
    references = [
        "AWS S3 Best Practices - Versioning",
        "CIS AWS Foundations Benchmark v1.4.0 (2.1.3)",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        if resource.resource_type != "aws_s3_bucket":
            return None

        # Check inline block
        inline_ver = resource.attributes.get("versioning")
        if inline_ver:
            if isinstance(inline_ver, list) and len(inline_ver) > 0:
                inline_ver = inline_ver[0]
            if isinstance(inline_ver, dict):
                enabled = inline_ver.get("enabled")
                if enabled is True or str(enabled).lower() == "true":
                    return None

        # Check separate aws_s3_bucket_versioning resource
        for other in all_resources:
            if other.resource_type == "aws_s3_bucket_versioning":
                target_bucket = str(other.attributes.get("bucket", ""))
                if (
                    target_bucket == resource.resource_name
                    or resource.resource_name in target_bucket
                    or target_bucket == resource.attributes.get("bucket", "")
                ):
                    v_config = other.attributes.get("versioning_configuration", {})
                    if isinstance(v_config, list) and len(v_config) > 0:
                        v_config = v_config[0]
                    if isinstance(v_config, dict):
                        status = v_config.get("status")
                        if status == "Enabled":
                            return None

        return self.create_finding(
            resource=resource,
            evidence={"versioning_enabled": False},
            evidence_text="S3 bucket does not have versioning enabled inline or via aws_s3_bucket_versioning.",
            severity=Severity.MEDIUM,
            status=EvaluationStatus.CONFIRMED,
        )


class S3MissingPublicAccessBlockRule(TerraformRule):
    """Detects S3 buckets that do not enforce Public Access Blocks."""
    rule_id = "CS-TF-S3-004"
    name = "S3 Public Access Block Missing or Permissive"
    description = "S3 bucket lacks an associated `aws_s3_bucket_public_access_block` resource with all 4 protections enabled."
    severity = Severity.HIGH
    category = FindingCategory.STORAGE
    security_impact = (
        "Without public access blocks, future policy or ACL changes can inadvertently expose the bucket publicly."
    )
    recommended_remediation = (
        "Create an `aws_s3_bucket_public_access_block` resource setting `block_public_acls = true`, "
        "`block_public_policy = true`, `ignore_public_acls = true`, and `restrict_public_buckets = true`."
    )
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (2.1.5)",
        "AWS Well-Architected Framework Security Pillar",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        if resource.resource_type != "aws_s3_bucket":
            return None

        for other in all_resources:
            if other.resource_type == "aws_s3_bucket_public_access_block":
                target = str(other.attributes.get("bucket", ""))
                if (
                    target == resource.resource_name
                    or resource.resource_name in target
                    or target == resource.attributes.get("bucket", "")
                ):
                    b_acls = other.attributes.get("block_public_acls")
                    b_policy = other.attributes.get("block_public_policy")
                    i_acls = other.attributes.get("ignore_public_acls")
                    r_buckets = other.attributes.get("restrict_public_buckets")
                    
                    all_blocked = all(
                        v is True or str(v).lower() == "true"
                        for v in [b_acls, b_policy, i_acls, r_buckets]
                    )
                    if all_blocked:
                        return None
                    else:
                        return self.create_finding(
                            resource=resource,
                            evidence={
                                "block_public_acls": b_acls,
                                "block_public_policy": b_policy,
                                "ignore_public_acls": i_acls,
                                "restrict_public_buckets": r_buckets,
                            },
                            evidence_text="aws_s3_bucket_public_access_block exists but one or more protection flags are false.",
                            severity=Severity.HIGH,
                            status=EvaluationStatus.CONFIRMED,
                        )

        return self.create_finding(
            resource=resource,
            evidence={"public_access_block_found": False},
            evidence_text="No associated aws_s3_bucket_public_access_block found for bucket.",
            severity=Severity.HIGH,
            status=EvaluationStatus.CONFIRMED,
        )


class S3PublicPolicyRule(TerraformRule):
    """Detects S3 bucket policies that grant open public access."""
    rule_id = "CS-TF-S3-005"
    name = "S3 Bucket Policy Grants Public Access"
    description = "S3 bucket policy allows unrestricted access to Principal '*' without IP or condition constraints."
    severity = Severity.CRITICAL
    category = FindingCategory.STORAGE
    security_impact = (
        "Unauthenticated external attackers can access or modify bucket data directly over the internet."
    )
    recommended_remediation = (
        "Restrict Principal to specific IAM ARNs or service principals, and apply Condition keys."
    )
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (2.1.5)",
        "MITRE ATT&CK T1530",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        raw_policy = None
        if resource.resource_type == "aws_s3_bucket_policy":
            raw_policy = resource.attributes.get("policy")
        elif resource.resource_type == "aws_s3_bucket":
            raw_policy = resource.attributes.get("policy")

        if not raw_policy:
            return None

        # If policy is dynamic jsonencode or variable
        if isinstance(raw_policy, str) and "${" in raw_policy:
            return self.create_finding(
                resource=resource,
                evidence={"policy_expression": raw_policy},
                evidence_text=f"Bucket policy contains dynamic expression: {raw_policy[:60]}...",
                severity=Severity.MEDIUM,
                status=EvaluationStatus.UNKNOWN,
                custom_explanation="Policy contains dynamic expression or variable that cannot be statically resolved.",
            )

        policy_dict = None
        if isinstance(raw_policy, dict):
            policy_dict = raw_policy
        elif isinstance(raw_policy, str):
            try:
                policy_dict = json.loads(raw_policy)
            except Exception:
                pass

        if policy_dict and isinstance(policy_dict, dict):
            statements = policy_dict.get("Statement", [])
            if isinstance(statements, dict):
                statements = [statements]
            for stmt in statements:
                if not isinstance(stmt, dict):
                    continue
                effect = stmt.get("Effect", "")
                principal = stmt.get("Principal", "")
                condition = stmt.get("Condition")
                
                is_public = False
                if principal == "*":
                    is_public = True
                elif isinstance(principal, dict) and principal.get("AWS") == "*":
                    is_public = True

                if effect == "Allow" and is_public and not condition:
                    return self.create_finding(
                        resource=resource,
                        evidence={"statement": stmt},
                        evidence_text="Statement grants 'Allow' to Principal '*' without Condition.",
                        severity=Severity.CRITICAL,
                        status=EvaluationStatus.CONFIRMED,
                    )

        return None
