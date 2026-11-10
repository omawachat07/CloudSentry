"""Core domain models for CloudSentry using Pydantic v2."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFORMATIONAL = "INFORMATIONAL"


class FindingCategory(str, Enum):
    STORAGE = "STORAGE"
    NETWORK = "NETWORK"
    IAM = "IAM"
    LOGGING = "LOGGING"


class EvaluationStatus(str, Enum):
    CONFIRMED = "CONFIRMED"
    UNKNOWN = "UNKNOWN"
    NOT_EVALUATED = "NOT_EVALUATED"


class Confidence(str, Enum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class AlertType(str, Enum):
    CONFIRMED_EXPOSURE = "CONFIRMED_EXPOSURE"
    SUSPICIOUS_ACTIVITY = "SUSPICIOUS_ACTIVITY"
    BASELINE_DEVIATION = "BASELINE_DEVIATION"
    UNVERIFIED_INDICATOR = "UNVERIFIED_INDICATOR"
    INFORMATIONAL = "INFORMATIONAL"


class VerificationStatus(str, Enum):
    FIXED = "FIXED"
    FIXED_VERIFIED = "FIXED_VERIFIED"
    STILL_PRESENT = "STILL_PRESENT"
    PARTIALLY_REMEDIATED = "PARTIALLY_REMEDIATED"
    NOT_EVALUATED = "NOT_EVALUATED"
    REGRESSION_DETECTED = "REGRESSION_DETECTED"
    UNKNOWN = "UNKNOWN"


class TerraformFinding(BaseModel):
    """Represents a security weakness discovered in a Terraform file."""

    rule_id: str
    rule_name: str
    description: str
    severity: Severity
    category: FindingCategory
    affected_resource: str
    resource_type: str
    resource_name: str
    source_file: str
    resource_address: str
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    evidence: Dict[str, Any] = Field(default_factory=dict)
    evidence_text: str = ""
    security_impact: str
    recommended_remediation: str
    references: List[str] = Field(default_factory=list)
    confidence: Confidence = Confidence.HIGH
    limitations: str = "Static evaluation based on parsed HCL AST."
    status: EvaluationStatus = EvaluationStatus.CONFIRMED


class CloudTrailRecord(BaseModel):
    """Represents a normalized CloudTrail audit event."""

    event_id: str
    event_time: Optional[datetime] = None
    event_time_raw: Optional[str] = None
    timestamp_valid: bool = True
    timestamp_error: Optional[str] = None
    event_source: str
    event_name: str
    aws_region: str
    source_ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    user_identity: Dict[str, Any] = Field(default_factory=dict)
    principal_id: Optional[str] = None
    arn: Optional[str] = None
    account_id: Optional[str] = None
    user_name: Optional[str] = None
    request_parameters: Dict[str, Any] = Field(default_factory=dict)
    response_elements: Optional[Dict[str, Any]] = None
    resources: List[Dict[str, Any]] = Field(default_factory=list)
    error_code: Optional[str] = None
    error_message: Optional[str] = None
    read_only: Optional[bool] = None
    file_order_index: int = 0
    raw_json: Dict[str, Any] = Field(default_factory=dict)


class DetectionAlert(BaseModel):
    """Represents a suspicious activity alert detected in CloudTrail logs."""

    alert_id: str
    rule_id: str
    rule_name: str
    severity: Severity
    alert_type: AlertType
    title: str
    explanation: str
    supporting_event_ids: List[str] = Field(default_factory=list)
    affected_resources: List[str] = Field(default_factory=list)
    mitre_technique: Optional[str] = None
    mitre_tactic: Optional[str] = None
    remediation: str
    confidence: Confidence = Confidence.HIGH
    limitations: str = "Heuristic detection based on provided synthetic/audit logs."
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class CorrelatedFinding(BaseModel):
    """Correlates a preventative Terraform finding with detective CloudTrail events."""

    terraform_finding: TerraformFinding
    cloudtrail_alerts: List[DetectionAlert] = Field(default_factory=list)
    supporting_events: List[CloudTrailRecord] = Field(default_factory=list)
    correlation_type: (
        str  # e.g., "DIRECT_RESOURCE_MATCH", "PRINCIPAL_TARGET_MATCH", "NONE"
    )
    correlation_explanation: str
    confidence: Confidence = Confidence.HIGH


class RemediationVerification(BaseModel):
    """Tracks whether a specific Terraform finding was resolved in a remediated configuration."""

    rule_id: str
    rule_name: str
    resource_address: str
    original_severity: Severity
    remediation_status: VerificationStatus
    explanation: str
    original_finding: TerraformFinding
    remediated_finding: Optional[TerraformFinding] = None
    diff_summary: Optional[str] = None
    fingerprint: Optional[str] = None
    verification_id: Optional[str] = None
    original_scan_id: Optional[str] = None
    remediated_scan_id: Optional[str] = None
    verified_at: Optional[datetime] = None


class BaselineProfile(BaseModel):
    """Defines normal authorized activity parameters for baseline deviation detection."""

    profile_name: str = "Default Baseline"
    is_configured: bool = True
    allowed_regions: List[str] = Field(
        default_factory=lambda: ["us-east-1", "us-west-2"]
    )
    allowed_principals: List[str] = Field(default_factory=list)
    allowed_roles: List[str] = Field(default_factory=list)
    expected_accounts: List[str] = Field(default_factory=list)
    documented_exceptions: List[str] = Field(default_factory=list)
    sensitive_unapproved_actions: List[str] = Field(
        default_factory=lambda: [
            "DeleteTrail",
            "StopLogging",
            "DeleteBucketPolicy",
            "DeleteFlowLogs",
            "UpdateTrail",
        ]
    )
    max_sequence_window_minutes: int = 60
    last_updated: Optional[datetime] = None


INTERNAL_INPUT_SOURCES = {
    "ACCEPTANCE_TEST",
    "ACCEPTANCE_VALIDATION",
    "SAMPLE_FIXTURE",
    "DEMO_SCENARIO",
}

INTERNAL_SCAN_TYPES = {
    "ACCEPTANCE_VALIDATION",
    "ACCEPTANCE_TEST",
}


def is_user_scan(s: Dict[str, Any]) -> bool:
    """Returns True if the scan is an actual user-initiated assessment."""
    src = (s.get("input_source") or "").upper()
    stype = (s.get("scan_type") or "").upper()
    return src not in INTERNAL_INPUT_SOURCES and stype not in INTERNAL_SCAN_TYPES
