"""Collection of CloudTrail detection rules."""

from cloudsentry.detection.rules.base import DetectionRule
from cloudsentry.detection.rules.storage_rules import S3PublicExposureActivityRule
from cloudsentry.detection.rules.network_rules import (
    SecurityGroupOpenIngressActivityRule,
)
from cloudsentry.detection.rules.iam_rules import (
    IAMPolicyElevationActivityRule,
    SuspiciousAccessKeyCreationRule,
)
from cloudsentry.detection.rules.sequence_rules import (
    PrivilegeEscalationThenPersistenceSequenceRule,
)
from cloudsentry.detection.rules.baseline_rules import BaselineDeviationRule
from cloudsentry.detection.rules.logging_rules import CloudTrailTamperingActivityRule

ALL_DETECTION_RULES = [
    S3PublicExposureActivityRule(),
    SecurityGroupOpenIngressActivityRule(),
    IAMPolicyElevationActivityRule(),
    SuspiciousAccessKeyCreationRule(),
    PrivilegeEscalationThenPersistenceSequenceRule(),
    BaselineDeviationRule(),
]

EXTENDED_DETECTION_RULES = list(ALL_DETECTION_RULES) + [
    CloudTrailTamperingActivityRule(),
]

__all__ = [
    "DetectionRule",
    "ALL_DETECTION_RULES",
    "EXTENDED_DETECTION_RULES",
    "S3PublicExposureActivityRule",
    "SecurityGroupOpenIngressActivityRule",
    "IAMPolicyElevationActivityRule",
    "SuspiciousAccessKeyCreationRule",
    "PrivilegeEscalationThenPersistenceSequenceRule",
    "BaselineDeviationRule",
    "CloudTrailTamperingActivityRule",
]
