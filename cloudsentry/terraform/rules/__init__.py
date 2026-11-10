"""Collection of all Terraform static security rules."""

from cloudsentry.terraform.rules.base import TerraformRule
from cloudsentry.terraform.rules.iam import (
    IAMFullAdminAccessRule,
    IAMOverlyPermissiveTrustPolicyRule,
    IAMPrivilegeEscalationRule,
    IAMWildcardActionRule,
    IAMWildcardResourceRule,
)
from cloudsentry.terraform.rules.logging import (
    CloudTrailLoggingDisabledRule,
    CloudTrailMissingKMSEncryptionRule,
    CloudTrailNotMultiRegionRule,
)
from cloudsentry.terraform.rules.network import (
    SecurityGroupAllTrafficExposureRule,
    SecurityGroupRDPExposureRule,
    SecurityGroupSSHExposureRule,
    SecurityGroupUnrestrictedEgressRule,
)
from cloudsentry.terraform.rules.storage import (
    S3MissingEncryptionRule,
    S3MissingPublicAccessBlockRule,
    S3MissingVersioningRule,
    S3PublicACLRule,
    S3PublicPolicyRule,
)

ALL_TERRAFORM_RULES = [
    # Storage (5)
    S3PublicACLRule(),
    S3MissingEncryptionRule(),
    S3MissingVersioningRule(),
    S3MissingPublicAccessBlockRule(),
    S3PublicPolicyRule(),
    # Network (3)
    SecurityGroupSSHExposureRule(),
    SecurityGroupRDPExposureRule(),
    SecurityGroupAllTrafficExposureRule(),
    # IAM (4)
    IAMFullAdminAccessRule(),
    IAMWildcardActionRule(),
    IAMWildcardResourceRule(),
    IAMPrivilegeEscalationRule(),
    # Logging (3)
    CloudTrailLoggingDisabledRule(),
    CloudTrailMissingKMSEncryptionRule(),
    CloudTrailNotMultiRegionRule(),
]

EXTENDED_TERRAFORM_RULES = list(ALL_TERRAFORM_RULES) + [
    SecurityGroupUnrestrictedEgressRule(),
    IAMOverlyPermissiveTrustPolicyRule(),
]

__all__ = [
    "TerraformRule",
    "ALL_TERRAFORM_RULES",
    "EXTENDED_TERRAFORM_RULES",
    "S3PublicACLRule",
    "S3MissingEncryptionRule",
    "S3MissingVersioningRule",
    "S3MissingPublicAccessBlockRule",
    "S3PublicPolicyRule",
    "SecurityGroupSSHExposureRule",
    "SecurityGroupRDPExposureRule",
    "SecurityGroupAllTrafficExposureRule",
    "SecurityGroupUnrestrictedEgressRule",
    "IAMFullAdminAccessRule",
    "IAMWildcardActionRule",
    "IAMWildcardResourceRule",
    "IAMPrivilegeEscalationRule",
    "IAMOverlyPermissiveTrustPolicyRule",
    "CloudTrailLoggingDisabledRule",
    "CloudTrailMissingKMSEncryptionRule",
    "CloudTrailNotMultiRegionRule",
]
