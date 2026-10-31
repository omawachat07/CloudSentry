"""Base class for all Terraform static analysis security rules."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Dict, List, Optional

from cloudsentry.core.models import (
    Confidence,
    EvaluationStatus,
    FindingCategory,
    Severity,
    TerraformFinding,
)
from cloudsentry.terraform.parser import ParsedResource


class TerraformRule(ABC):
    """Abstract base rule for evaluating Terraform resources."""

    rule_id: str
    name: str
    description: str
    severity: Severity
    category: FindingCategory
    security_impact: str
    recommended_remediation: str
    references: List[str]
    confidence: Confidence = Confidence.HIGH
    limitations: str = "Evaluates static HCL resource definitions."

    @abstractmethod
    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        """Evaluates a single resource in the context of all parsed resources.
        
        Returns a TerraformFinding if a violation or unknown case is discovered,
        or None if compliant.
        """
        pass

    def create_finding(
        self,
        resource: ParsedResource,
        evidence: Dict[str, Any],
        evidence_text: str,
        severity: Optional[Severity] = None,
        status: EvaluationStatus = EvaluationStatus.CONFIRMED,
        custom_explanation: Optional[str] = None,
    ) -> TerraformFinding:
        """Helper to create a well-formed TerraformFinding."""
        return TerraformFinding(
            rule_id=self.rule_id,
            rule_name=self.name,
            description=custom_explanation or self.description,
            severity=severity or self.severity,
            category=self.category,
            affected_resource=resource.address,
            resource_type=resource.resource_type,
            resource_name=resource.resource_name,
            source_file=resource.source_file,
            resource_address=resource.address,
            line_start=resource.line_start,
            line_end=resource.line_end,
            evidence=evidence,
            evidence_text=evidence_text,
            security_impact=self.security_impact,
            recommended_remediation=self.recommended_remediation,
            references=self.references,
            confidence=self.confidence,
            limitations=self.limitations,
            status=status,
        )
