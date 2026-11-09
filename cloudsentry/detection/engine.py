"""Detection engine executing rules across normalized CloudTrail audit events."""

from __future__ import annotations

from typing import List, Optional

from cloudsentry.core.models import CloudTrailRecord, DetectionAlert, Severity
from cloudsentry.detection.rules import ALL_DETECTION_RULES, DetectionRule


class DetectionEngine:
    """Detection engine executing behavioral, signature, and sequence rules against CloudTrail events."""

    def __init__(self, rules: Optional[List[DetectionRule]] = None):
        self.rules = rules if rules is not None else list(ALL_DETECTION_RULES)

    def analyze(self, records: List[CloudTrailRecord]) -> List[DetectionAlert]:
        """Runs all detection rules against the given CloudTrail records."""
        # Ensure records are sorted chronologically
        sorted_records = sorted(
            records, key=lambda r: (r.event_time, r.file_order_index)
        )

        alerts: List[DetectionAlert] = []
        for rule in self.rules:
            rule_alerts = rule.evaluate(sorted_records)
            alerts.extend(rule_alerts)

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
