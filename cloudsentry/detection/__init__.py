"""CloudTrail detection and baseline package."""

from cloudsentry.detection.baseline import BaselineAnalyzer
from cloudsentry.detection.engine import DetectionEngine
from cloudsentry.detection.rules import (
    ALL_DETECTION_RULES,
    EXTENDED_DETECTION_RULES,
    DetectionRule,
)

__all__ = [
    "DetectionEngine",
    "BaselineAnalyzer",
    "DetectionRule",
    "ALL_DETECTION_RULES",
    "EXTENDED_DETECTION_RULES",
]
