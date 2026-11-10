"""Detection rules for baseline deviations in CloudTrail activity."""

from __future__ import annotations

from typing import List, Optional

from cloudsentry.cloudtrail.normalizer import CloudTrailNormalizer
from cloudsentry.core.models import (
    AlertType,
    BaselineProfile,
    CloudTrailRecord,
    Confidence,
    DetectionAlert,
    Severity,
)
from cloudsentry.detection.rules.base import DetectionRule


class BaselineDeviationRule(DetectionRule):
    """Detects activity deviating from a documented organization baseline."""

    rule_id = "CS-CT-BASE-001"
    name = "Activity Outside Documented Baseline"
    description = "CloudTrail event involves an unexpected region, unapproved sensitive API action, or unauthorized principal."
    severity = Severity.MEDIUM
    alert_type = AlertType.BASELINE_DEVIATION
    mitre_technique = "T1562 / T1078: Impair Defenses / Valid Accounts"
    mitre_tactic = "Defense Evasion / Initial Access"
    remediation = (
        "Verify whether the unapproved region or sensitive call corresponds to an authorized operational change. "
        "Update the organization baseline or revoke unauthorized access."
    )
    confidence = Confidence.HIGH
    limitations = (
        "Deviations are indicators of anomaly, not definitive proof of malicious compromise. "
        "Baseline must be configured accurately to prevent false positives."
    )

    def __init__(self, baseline: Optional[BaselineProfile] = None):
        self.baseline = baseline or BaselineProfile()

    def evaluate(self, records: List[CloudTrailRecord]) -> List[DetectionAlert]:
        alerts = []
        for r in records:
            has_known_caller = CloudTrailNormalizer.has_known_principal(r)
            principal = CloudTrailNormalizer.get_effective_principal(r)
            ident_type = CloudTrailNormalizer.get_identity_type(r)
            title_caller = (
                f"'{principal}'"
                if has_known_caller
                else f"Caller (Identity Type: '{ident_type}', details Unavailable)"
            )
            reasons = []

            # If baseline is not configured, deviation analysis is strictly limited to high-risk impairment actions
            if self.baseline.is_configured:
                # Check unapproved region (ignoring 'global' for IAM / STS)
                if (
                    r.aws_region
                    and r.aws_region not in ["global", "us-east-1"]
                    and self.baseline.allowed_regions
                ):
                    if r.aws_region not in self.baseline.allowed_regions:
                        reasons.append(
                            f"Region '{r.aws_region}' is outside approved regions ({', '.join(self.baseline.allowed_regions)})"
                        )

                # Check unexpected principal if allowed_principals defined
                if (
                    self.baseline.allowed_principals
                    and principal not in self.baseline.allowed_principals
                ):
                    reasons.append(
                        f"Principal '{principal}' is not in approved principals baseline"
                    )

            # Check sensitive unapproved actions (e.g. DeleteTrail, StopLogging)
            if r.event_name in self.baseline.sensitive_unapproved_actions:
                reasons.append(
                    f"Action '{r.event_name}' is a high-risk security impairment action"
                )

            if reasons:
                # Severity depends on reason
                is_defense_impairment = any(
                    "DeleteTrail" in reason or "StopLogging" in reason
                    for reason in reasons
                )
                severity = Severity.HIGH if is_defense_impairment else Severity.MEDIUM

                event_time_str = (
                    r.event_time.strftime("%Y-%m-%d %H:%M:%S UTC")
                    if (r.timestamp_valid and r.event_time is not None)
                    else "Timestamp unavailable"
                )
                rule_conf = Confidence.HIGH if has_known_caller else Confidence.MEDIUM
                attr_lim = (
                    ""
                    if has_known_caller
                    else " Caller identity could not be definitively attributed because userIdentity lacks userName, ARN, and principalId."
                )
                ts_lim = (
                    ""
                    if r.timestamp_valid
                    else " Event timestamp is unavailable/invalid; excluded from time-based sequence correlation."
                )

                alerts.append(
                    self.create_alert(
                        title=f"Baseline Deviation: {r.event_name} by {title_caller}",
                        explanation=(
                            "Audit event deviated from baseline configuration:\n"
                            + "\n".join(f"- {reason}" for reason in reasons)
                            + f"\n(Event occurred at {event_time_str} from IP {r.source_ip_address or 'Unknown'})"
                        ),
                        supporting_event_ids=[r.event_id],
                        affected_resources=CloudTrailNormalizer.extract_affected_resource_names(
                            r
                        )
                        or [r.event_source],
                        alert_type=AlertType.BASELINE_DEVIATION,
                        severity=severity,
                        confidence=rule_conf,
                        limitations=self.limitations + attr_lim + ts_lim,
                    )
                )

        return alerts
