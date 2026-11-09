"""Terraform security analysis engine."""

from __future__ import annotations

from pathlib import Path
from typing import List, Optional, Union

from cloudsentry.core.models import Severity, TerraformFinding
from cloudsentry.terraform.parser import (
    ParsedResource,
    ParsedTerraformFile,
    TerraformParser,
)
from cloudsentry.terraform.rules import ALL_TERRAFORM_RULES, TerraformRule


class TerraformEngine:
    """Executes registered static security rules against parsed Terraform configurations."""

    def __init__(self, rules: Optional[List[TerraformRule]] = None):
        self.rules = rules if rules is not None else list(ALL_TERRAFORM_RULES)
        self.parser = TerraformParser()

    def analyze_file(self, file_path: Union[str, Path]) -> List[TerraformFinding]:
        """Analyzes a single Terraform file on disk."""
        parsed_file = self.parser.parse_file(file_path)
        return self.analyze_parsed_files([parsed_file])

    def analyze_directory(self, dir_path: Union[str, Path]) -> List[TerraformFinding]:
        """Analyzes all Terraform files in a directory."""
        parsed_files = self.parser.parse_directory(dir_path)
        return self.analyze_parsed_files(parsed_files)

    def analyze_archive(
        self, zip_source: Union[str, Path, bytes]
    ) -> List[TerraformFinding]:
        """Analyzes all Terraform configurations within an uploaded ZIP archive."""
        parsed_files = self.parser.parse_archive(zip_source)
        return self.analyze_parsed_files(parsed_files)

    def analyze_content(
        self, content: str, source_file: str = "inline.tf"
    ) -> List[TerraformFinding]:
        """Analyzes in-memory HCL content."""
        parsed_file = self.parser.parse_string(content, source_file=source_file)
        return self.analyze_parsed_files([parsed_file])

    def analyze_parsed_files(
        self, parsed_files: List[ParsedTerraformFile]
    ) -> List[TerraformFinding]:
        """Analyzes a list of pre-parsed Terraform files."""
        # Aggregate all resources across files
        all_resources: List[ParsedResource] = []
        for pf in parsed_files:
            all_resources.extend(pf.resources)

        findings: List[TerraformFinding] = []
        for resource in all_resources:
            for rule in self.rules:
                finding = rule.evaluate(resource, all_resources)
                if finding:
                    findings.append(finding)

        # Sort findings: CRITICAL > HIGH > MEDIUM > LOW > INFORMATIONAL
        severity_order = {
            Severity.CRITICAL: 0,
            Severity.HIGH: 1,
            Severity.MEDIUM: 2,
            Severity.LOW: 3,
            Severity.INFORMATIONAL: 4,
        }
        findings.sort(key=lambda f: severity_order.get(f.severity, 5))
        return findings
