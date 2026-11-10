"""High-risk multi-event sequence detection rule."""

from __future__ import annotations

from datetime import timedelta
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


class PrivilegeEscalationThenPersistenceSequenceRule(DetectionRule):
    """Detects multi-event attack sequence: IAM policy elevation followed by Access Key creation."""

    rule_id = "CS-CT-SEQ-001"
    name = "High-Risk Sequence: IAM Policy Elevation Followed by Access Key Creation"
    description = (
        "Correlates an IAM privilege escalation (e.g., AdministratorAccess attachment) "
        "with an immediate Access Key generation for the same identity within 60 minutes."
    )
    severity = Severity.CRITICAL
    alert_type = AlertType.CONFIRMED_EXPOSURE
    mitre_technique = (
        "T1098 / T1078.004: Account Manipulation with Valid Cloud Credentials"
    )
    mitre_tactic = "Privilege Escalation & Persistence"
    remediation = (
        "1. Immediately revoke the newly created access key.\n"
        "2. Detach the administrative policy from the affected user.\n"
        "3. Quarantine the user session and initiate an incident response triage."
    )
    confidence = Confidence.HIGH
    limitations = (
        "Requires both events to share exact matching target identity and strictly occur within "
        "the configured 60-minute window. Does not trigger if either event is missing or identities conflict."
    )

    def __init__(self, time_window_minutes: int = 60):
        self.time_window = timedelta(minutes=time_window_minutes)

    def evaluate(self, records: List[CloudTrailRecord]) -> List[DetectionAlert]:
        alerts = []
        # Exclude records with missing or invalid timestamps from sequence correlation
        valid_records = [
            r for r in records if r.timestamp_valid and r.event_time is not None
        ]
        sorted_records = sorted(
            valid_records,
            key=lambda r: (
                r.event_time,  # Safe: None filtered out above
                r.file_order_index,
            ),
        )

        elevation_events: List[CloudTrailRecord] = []
        key_creation_events: List[CloudTrailRecord] = []

        for r in sorted_records:
            if CloudTrailNormalizer.is_failed_call(r):
                continue

            # Identify candidate elevation events
            if r.event_name in ["AttachUserPolicy", "PutUserPolicy"]:
                target_user = r.request_parameters.get("userName")
                policy_arn = r.request_parameters.get("policyArn", "")
                # Ensure it's an elevated policy or broad policy
                if target_user and (
                    "Admin" in policy_arn
                    or "PowerUser" in policy_arn
                    or r.event_name == "PutUserPolicy"
                ):
                    elevation_events.append(r)

            # Identify key creation events
            elif r.event_name == "CreateAccessKey":
                caller = CloudTrailNormalizer.get_effective_principal(r)
                target_user = r.request_parameters.get("userName") or caller
                if target_user:
                    key_creation_events.append(r)

        # Correlate sequences across identical identities
        for elev in elevation_events:
            elev_user = elev.request_parameters.get("userName")
            for key_ev in key_creation_events:
                key_user = key_ev.request_parameters.get(
                    "userName"
                ) or CloudTrailNormalizer.get_effective_principal(key_ev)

                # Check identity match strictly
                if elev_user and key_user and elev_user.lower() == key_user.lower():
                    # Check chronological sequence and time window
                    assert elev.event_time is not None
                    assert key_ev.event_time is not None
                    time_diff = key_ev.event_time - elev.event_time
                    if timedelta(0) <= time_diff <= self.time_window:
                        minutes_elapsed = round(time_diff.total_seconds() / 60, 1)
                        has_elev_caller = CloudTrailNormalizer.has_known_principal(elev)
                        elev_caller = CloudTrailNormalizer.get_effective_principal(elev)
                        elev_caller_desc = (
                            f"Principal '{elev_caller}'"
                            if has_elev_caller
                            else f"Caller (Identity Type: '{CloudTrailNormalizer.get_identity_type(elev)}', identity details Unavailable)"
                        )
                        alerts.append(
                            self.create_alert(
                                title=f"Privilege Escalation & Persistence Sequence on User '{elev_user}'",
                                explanation=(
                                    f"Step 1: {elev_caller_desc} executed {elev.event_name} "
                                    f"elevating permissions for '{elev_user}' at {elev.event_time.strftime('%Y-%m-%d %H:%M:%S UTC')}.\n"
                                    f"Step 2: Access key generated for '{elev_user}' {minutes_elapsed} minutes later "
                                    f"at {key_ev.event_time.strftime('%Y-%m-%d %H:%M:%S UTC')}.\n"
                                    f"This strongly indicates intentional lateral persistence following privilege escalation."
                                ),
                                supporting_event_ids=[elev.event_id, key_ev.event_id],
                                affected_resources=[elev_user],
                                alert_type=AlertType.CONFIRMED_EXPOSURE,
                                severity=Severity.CRITICAL,
                            )
                        )

        return alerts
