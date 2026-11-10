"""Base detection rule interface for CloudTrail analysis."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import List, Optional

from cloudsentry.core.models import (
    AlertType,
    CloudTrailRecord,
    Confidence,
    DetectionAlert,
    Severity,
)


class DetectionRule(ABC):
    """Abstract base class for all CloudTrail detection rules."""

    rule_id: str
    name: str
    description: str
    severity: Severity
    alert_type: AlertType
    mitre_technique: Optional[str] = None
    mitre_tactic: Optional[str] = None
    remediation: str
    confidence: Confidence = Confidence.HIGH
    limitations: str = "Analysis limited to provided CloudTrail audit records."

    @abstractmethod
    def evaluate(self, records: List[CloudTrailRecord]) -> List[DetectionAlert]:
        """Evaluates a list of sorted CloudTrail records and yields any triggered DetectionAlerts."""
        pass

    def create_alert(
        self,
        title: str,
        explanation: str,
        supporting_event_ids: List[str],
        affected_resources: List[str],
        alert_type: Optional[AlertType] = None,
        severity: Optional[Severity] = None,
        confidence: Optional[Confidence] = None,
        limitations: Optional[str] = None,
    ) -> DetectionAlert:
        """Helper to create a DetectionAlert."""
        return DetectionAlert(
            alert_id=f"{self.rule_id}-{len(supporting_event_ids)}-{supporting_event_ids[0] if supporting_event_ids else '0'}",
            rule_id=self.rule_id,
            rule_name=self.name,
            severity=severity or self.severity,
            alert_type=alert_type or self.alert_type,
            title=title,
            explanation=explanation,
            supporting_event_ids=supporting_event_ids,
            affected_resources=affected_resources,
            mitre_technique=self.mitre_technique,
            mitre_tactic=self.mitre_tactic,
            remediation=self.remediation,
            confidence=confidence or self.confidence,
            limitations=limitations or self.limitations,
        )
