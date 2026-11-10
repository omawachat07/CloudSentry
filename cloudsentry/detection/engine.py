"""Detection engine executing rules across normalized CloudTrail audit events."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import List, Optional

from cloudsentry.core.models import CloudTrailRecord, DetectionAlert, Severity
from cloudsentry.detection.rules import ALL_DETECTION_RULES, DetectionRule


class DetectionEngine:
    """Detection engine executing behavioral, signature, and sequence rules against CloudTrail events."""

    def __init__(self, rules: Optional[List[DetectionRule]] = None):
        self.rules = rules if rules is not None else list(ALL_DETECTION_RULES)

    def analyze(self, records: List[CloudTrailRecord]) -> List[DetectionAlert]:
        """Runs all detection rules against the given CloudTrail records."""
        # Ensure records are sorted chronologically, placing unavailable timestamps at the end
        sorted_records = sorted(
            records,
            key=lambda r: (
                0 if r.event_time is not None else 1,
                r.event_time
                if r.event_time is not None
                else datetime.max.replace(tzinfo=timezone.utc),
                r.file_order_index,
            ),
        )

        alerts: List[DetectionAlert] = []
        for rule in self.rules:
            rule_alerts = rule.evaluate(sorted_records)
            alerts.extend(rule_alerts)

        # Suppress redundant generic baseline deviation alerts when dedicated CS-CT-LOG-001 covers the event,
        # unless baseline deviation includes a specific region or principal deviation.
        log_tampering_event_ids = {
            eid
            for a in alerts
            if a.rule_id == "CS-CT-LOG-001"
            for eid in a.supporting_event_ids
        }

        if log_tampering_event_ids:
            filtered_alerts: List[DetectionAlert] = []
            for alert in alerts:
                if alert.rule_id == "CS-CT-BASE-001":
                    is_covered = any(
                        eid in log_tampering_event_ids
                        for eid in alert.supporting_event_ids
                    )
                    if is_covered:
                        has_region_deviation = (
                            "is outside approved regions" in alert.explanation
                        )
                        has_principal_deviation = (
                            "is not in approved principals baseline"
                            in alert.explanation
                        )
                        if not (has_region_deviation or has_principal_deviation):
                            continue
                filtered_alerts.append(alert)
            alerts = filtered_alerts

        # Sort alerts by severity
        severity_rank = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFORMATIONAL: 4,
        }
        alerts.sort(key=lambda a: severity_rank.get(a.severity, 5))
        return alerts
