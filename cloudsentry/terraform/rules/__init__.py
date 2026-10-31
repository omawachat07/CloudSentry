"""Collection of all Terraform static security rules."""
from cloudsentry.terraform.rules.base import TerraformRule
from cloudsentry.terraform.rules.storage import (
    S3PublicACLRule,
    S3MissingEncryptionRule,
    S3MissingVersioningRule,
    S3MissingPublicAccessBlockRule,
    S3PublicPolicyRule,
)
from cloudsentry.terraform.rules.network import (
    SecurityGroupSSHExposureRule,
    SecurityGroupRDPExposureRule,
    SecurityGroupAllTrafficExposureRule,
)
from cloudsentry.terraform.rules.iam import (
    IAMFullAdminAccessRule,
    IAMWildcardActionRule,
    IAMWildcardResourceRule,
    IAMPrivilegeEscalationRule,
)
from cloudsentry.terraform.rules.logging import (
    CloudTrailLoggingDisabledRule,
    CloudTrailMissingKMSEncryptionRule,
    CloudTrailNotMultiRegionRule,
)

ALL_TERRAFORM_RULES = [
    # Storage
    S3PublicACLRule(),
    S3MissingEncryptionRule(),
    S3MissingVersioningRule(),
    S3MissingPublicAccessBlockRule(),
    S3PublicPolicyRule(),
    # Network
    SecurityGroupSSHExposureRule(),
    SecurityGroupRDPExposureRule(),
    SecurityGroupAllTrafficExposureRule(),
    # IAM
    IAMFullAdminAccessRule(),
    IAMWildcardActionRule(),
    IAMWildcardResourceRule(),
    IAMPrivilegeEscalationRule(),
    # Logging
    CloudTrailLoggingDisabledRule(),
    CloudTrailMissingKMSEncryptionRule(),
    CloudTrailNotMultiRegionRule(),
]

__all__ = [
    "TerraformRule",
    "ALL_TERRAFORM_RULES",
    "S3PublicACLRule",
    "S3MissingEncryptionRule",
    "S3MissingVersioningRule",
    "S3MissingPublicAccessBlockRule",
    "S3PublicPolicyRule",
    "SecurityGroupSSHExposureRule",
    "SecurityGroupRDPExposureRule",
    "SecurityGroupAllTrafficExposureRule",
    "IAMFullAdminAccessRule",
    "IAMWildcardActionRule",
    "IAMWildcardResourceRule",
    "IAMPrivilegeEscalationRule",
    "CloudTrailLoggingDisabledRule",
    "CloudTrailMissingKMSEncryptionRule",
    "CloudTrailNotMultiRegionRule",
]
