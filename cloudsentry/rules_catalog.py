"""Central rule catalog for CloudSentry preventative and detective cloud security rules."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from cloudsentry.detection.rules import EXTENDED_DETECTION_RULES
from cloudsentry.terraform.rules import EXTENDED_TERRAFORM_RULES


@dataclass
class CatalogRuleEntry:
    rule_id: str
    rule_name: str
    rule_type: str  # "PREVENTATIVE_IAC" or "DETECTIVE_CLOUDTRAIL"
    category: str
    severity: str
    description: str
    detection_conditions: str
    required_fields: List[str]
    supported_evidence: str
    mitre_attack: Optional[str]
    remediation_guidance: str
    associated_tests: List[str]
    rule_version: str = "2.0.0"


class RuleCatalog:
    """Provides searchable query interface across all CloudSentry security rules."""

    def __init__(self) -> None:
        self.rules: Dict[str, CatalogRuleEntry] = {}
        self._populate_catalog()

    def _populate_catalog(self) -> None:
        # 1. Preventative Terraform Rules
        for r in EXTENDED_TERRAFORM_RULES:
            refs = getattr(r, "references", [])
            mitre = next((ref for ref in refs if "MITRE" in ref), None)
            self.rules[r.rule_id] = CatalogRuleEntry(
                rule_id=r.rule_id,
                rule_name=r.name,
                rule_type="PREVENTATIVE_IAC",
                category=r.category.value,
                severity=r.severity.value,
                description=r.description,
                detection_conditions=f"Static AST inspection of resource block '{r.rule_id.split('-')[2]}'",
                required_fields=["resource_type", "attributes"],
                supported_evidence="Source HCL snippet, attribute key/value, line range",
                mitre_attack=mitre,
                remediation_guidance=r.recommended_remediation,
                associated_tests=[
                    "tests/test_terraform_rules.py",
                    "tests/test_end_to_end.py",
                ],
                rule_version="2.0.0",
            )

        # 2. Detective CloudTrail Rules
        for dr in EXTENDED_DETECTION_RULES:
            mitre_str = None
            if hasattr(dr, "mitre_technique") and dr.mitre_technique:
                mitre_str = (
                    f"{dr.mitre_technique} ({getattr(dr, 'mitre_tactic', 'Tactics')})"
                )

            self.rules[dr.rule_id] = CatalogRuleEntry(
                rule_id=dr.rule_id,
                rule_name=dr.name,
                rule_type="DETECTIVE_CLOUDTRAIL",
                category="AUDIT_DETECTION",
                severity=dr.severity.value,
                description=dr.description,
                detection_conditions=f"Evaluates normalized CloudTrail events matching rule '{dr.rule_id}'",
                required_fields=[
                    "eventName",
                    "eventTime",
                    "userIdentity",
                    "requestParameters",
                ],
                supported_evidence="Normalized event timestamps, caller ARN, target resource, requestParameters",
                mitre_attack=mitre_str,
                remediation_guidance=dr.remediation,
                associated_tests=[
                    "tests/test_detection_rules.py",
                    "tests/test_end_to_end.py",
                ],
                rule_version="2.0.0",
            )

    def get_rule(self, rule_id: str) -> Optional[CatalogRuleEntry]:
        """Retrieves rule entry by ID."""
        return self.rules.get(rule_id.strip())

    def get_preventative_rules(self) -> List[CatalogRuleEntry]:
        """Returns all preventative IaC rules."""
        return self.list_rules(rule_type="PREVENTATIVE_IAC")

    def get_detective_rules(self) -> List[CatalogRuleEntry]:
        """Returns all detective CloudTrail rules."""
        return self.list_rules(rule_type="DETECTIVE_CLOUDTRAIL")

    def get_all_rules(self) -> List[CatalogRuleEntry]:
        """Returns all rules in the catalog."""
        return self.list_rules()

    def list_rules(
        self,
        rule_type: Optional[str] = None,
        severity: Optional[str] = None,
        search_query: Optional[str] = None,
    ) -> List[CatalogRuleEntry]:
        """Filters catalog rules by type, severity, or free text."""
        results = list(self.rules.values())
        if rule_type:
            results = [r for r in results if r.rule_type == rule_type]
        if severity:
            results = [r for r in results if r.severity == severity]
        if search_query:
            q = search_query.lower()
            results = [
                r
                for r in results
                if q in r.rule_id.lower()
                or q in r.rule_name.lower()
                or q in r.description.lower()
            ]
        return sorted(results, key=lambda r: r.rule_id)
