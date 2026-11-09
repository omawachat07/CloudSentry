"""Baseline analyzer for comparing CloudTrail activity against expected organizational baselines."""

from __future__ import annotations

import json
from pathlib import Path
from typing import List, Optional, Union

from cloudsentry.core.exceptions import BaselineConfigError
from cloudsentry.core.models import BaselineProfile, CloudTrailRecord, DetectionAlert
from cloudsentry.detection.rules.baseline_rules import BaselineDeviationRule


class BaselineAnalyzer:
    """Manages baseline profiles and evaluates deviations in event streams."""

    def __init__(self, profile: Optional[BaselineProfile] = None):
        self.profile = profile or BaselineProfile()
        self.rule = BaselineDeviationRule(self.profile)

    @classmethod
    def from_file(cls, path: Union[str, Path]) -> BaselineAnalyzer:
        """Loads baseline from a JSON file."""
        file_path = Path(path)
        if not file_path.is_file():
            raise BaselineConfigError(f"Baseline configuration file not found: {path}")

        try:
            content = file_path.read_text(encoding="utf-8")
            data = json.loads(content)
            profile = BaselineProfile(**data)
            return cls(profile)
        except Exception as e:
            raise BaselineConfigError(f"Failed to load baseline profile: {e}") from e

    def analyze(self, records: List[CloudTrailRecord]) -> List[DetectionAlert]:
        """Runs baseline deviation detection across CloudTrail records."""
        return self.rule.evaluate(records)
