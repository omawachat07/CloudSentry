"""CloudTrail detective rule for detecting logging tampering and defense impairment."""

from __future__ import annotations

from typing import List

from cloudsentry.cloudtrail.normalizer import CloudTrailNormalizer
from cloudsentry.core.models import (
    AlertType,
    CloudTrailRecord,
    Confidence,
    DetectionAlert,
    Severity,
)
from cloudsentry.detection.rules.base import DetectionRule


class CloudTrailTamperingActivityRule(DetectionRule):
    """Detects StopLogging, DeleteTrail, or UpdateTrail defense impairment actions in CloudTrail."""

    rule_id = "CS-CT-LOG-001"
    name = "CloudTrail Audit Logging Tampering / Defense Impairment"
    description = (
        "CloudTrail event records an action that disables, deletes, or impairs audit log delivery "
        "(e.g., StopLogging, DeleteTrail, or UpdateTrail)."
    )
    severity = Severity.CRITICAL
    alert_type = AlertType.SUSPICIOUS_ACTIVITY
    mitre_technique = "T1562.001: Impair Defenses - Disable Cloud Logs"
    mitre_tactic = "Defense Evasion"
    remediation = (
        "Immediately re-enable CloudTrail logging via AWS Console or CLI ('aws cloudtrail start-logging'), "
        "lock down IAM permissions to prevent StopLogging/DeleteTrail using an SCP, and investigate caller credentials."
    )
    confidence = Confidence.HIGH

    TAMPERING_ACTIONS = {"StopLogging", "DeleteTrail", "UpdateTrail", "DeleteFlowLogs"}

    def evaluate(self, records: List[CloudTrailRecord]) -> List[DetectionAlert]:
        alerts = []
        for r in records:
            if r.event_name in self.TAMPERING_ACTIONS:
                has_known_caller = CloudTrailNormalizer.has_known_principal(r)
                principal = CloudTrailNormalizer.get_effective_principal(r)
                ident_type = CloudTrailNormalizer.get_identity_type(r)
                caller_desc = (
                    f"Principal '{principal}'"
                    if has_known_caller
                    else f"Caller (Identity Type: '{ident_type}', identity details Unavailable)"
                )
                rule_conf = Confidence.HIGH if has_known_caller else Confidence.MEDIUM
                trail_name = (
                    r.request_parameters.get("name")
                    or r.request_parameters.get("trailName")
                    or "UnknownTrail"
                )

                attribution_limitation = (
                    ""
                    if has_known_caller
                    else " Caller identity could not be definitively attributed because userIdentity lacks userName, ARN, and principalId."
                )
                ts_limitation = (
                    ""
                    if r.timestamp_valid
                    else " Event timestamp is unavailable/invalid; excluded from time-based sequence correlation."
                )
                explanation = (
                    f"{caller_desc} executed '{r.event_name}' targeting '{trail_name}' in region '{r.aws_region}'. "
                    f"This operation directly impairs audit visibility and blinds security monitoring. "
                    f"Recommended investigation: Verify authorized maintenance change window; check IP '{r.source_ip_address}' for anomalous geolocations."
                )

                alerts.append(
                    DetectionAlert(
                        alert_id=f"alert-{self.rule_id}-{r.event_id}",
                        rule_id=self.rule_id,
                        rule_name=self.name,
                        severity=self.severity,
                        alert_type=self.alert_type,
                        title=f"Audit Logging Tampering Detected: {r.event_name}",
                        explanation=explanation,
                        supporting_event_ids=[r.event_id],
                        affected_resources=[trail_name],
                        mitre_technique=self.mitre_technique,
                        mitre_tactic=self.mitre_tactic,
                        remediation=self.remediation,
                        confidence=rule_conf,
                        limitations="Identifies API call execution. Verify whether caller operated under an emergency change ticket."
                        + attribution_limitation
                        + ts_limitation,
                    )
                )
        return alerts
