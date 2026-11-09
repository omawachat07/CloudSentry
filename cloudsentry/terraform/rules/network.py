"""Network security rules for AWS Security Groups in Terraform."""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from cloudsentry.core.models import (
    EvaluationStatus,
    FindingCategory,
    Severity,
    TerraformFinding,
)
from cloudsentry.terraform.parser import ParsedResource
from cloudsentry.terraform.rules.base import TerraformRule

PUBLIC_CIDRS = {"0.0.0.0/0", "::/0"}


def is_cidr_public(cidr_list: Any) -> bool:
    """Checks if a CIDR block or list of CIDRs contains public/open access."""
    if isinstance(cidr_list, str):
        return cidr_list in PUBLIC_CIDRS
    if isinstance(cidr_list, list):
        for c in cidr_list:
            if isinstance(c, str) and c.strip().strip('"').strip("'") in PUBLIC_CIDRS:
                return True
    return False


def extract_ingress_rules(resource: ParsedResource) -> List[Dict[str, Any]]:
    """Extracts normalized ingress rule definitions from aws_security_group or aws_security_group_rule."""
    rules = []
    if resource.resource_type == "aws_security_group":
        ingress_blocks = resource.attributes.get("ingress", [])
        if isinstance(ingress_blocks, dict):
            ingress_blocks = [ingress_blocks]
        if isinstance(ingress_blocks, list):
            for block in ingress_blocks:
                if isinstance(block, dict):
                    rules.append(block)
    elif resource.resource_type == "aws_security_group_rule":
        rule_type = resource.attributes.get("type")
        if rule_type == "ingress":
            rules.append(resource.attributes)
    return rules


def extract_egress_rules(resource: ParsedResource) -> List[Dict[str, Any]]:
    """Extracts normalized egress rule definitions from aws_security_group or aws_security_group_rule."""
    rules = []
    if resource.resource_type == "aws_security_group":
        egress_blocks = resource.attributes.get("egress", [])
        if isinstance(egress_blocks, dict):
            egress_blocks = [egress_blocks]
        if isinstance(egress_blocks, list):
            for block in egress_blocks:
                if isinstance(block, dict):
                    rules.append(block)
    elif resource.resource_type == "aws_security_group_rule":
        rule_type = resource.attributes.get("type")
        if rule_type == "egress":
            rules.append(resource.attributes)
    return rules


class SecurityGroupSSHExposureRule(TerraformRule):
    """Detects Security Group rules allowing SSH (port 22) from the internet."""

    rule_id = "CS-TF-NET-001"
    name = "Security Group Ingress Exposes SSH (Port 22) to Internet"
    description = (
        "Security group allows inbound traffic on port 22 from 0.0.0.0/0 or ::/0."
    )
    severity = Severity.CRITICAL
    category = FindingCategory.NETWORK
    security_impact = (
        "Directly exposes Linux administrative SSH interfaces to brute-force attacks, port scanners, "
        "and remote exploitation from any host on the internet."
    )
    recommended_remediation = (
        "Restrict inbound SSH traffic to specific authorized corporate CIDR blocks, a VPN gateway, "
        "or replace direct SSH with AWS Systems Manager Session Manager."
    )
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (5.2)",
        "NIST 800-53 AC-17 Remote Access",
        "MITRE ATT&CK T1021.004 Remote Services: SSH",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        rules = extract_ingress_rules(resource)
        for r in rules:
            from_port = r.get("from_port")
            to_port = r.get("to_port")
            cidrs = r.get("cidr_blocks", []) or r.get("ipv6_cidr_blocks", [])

            # Check for unresolved variables
            if isinstance(cidrs, str) and "${" in cidrs:
                return self.create_finding(
                    resource=resource,
                    evidence={"cidr_blocks": cidrs},
                    evidence_text=f"CIDR block is an unresolved expression: {cidrs}",
                    severity=Severity.MEDIUM,
                    status=EvaluationStatus.UNKNOWN,
                )

            if is_cidr_public(cidrs):
                try:
                    fp = int(from_port) if from_port is not None else -1
                    tp = int(to_port) if to_port is not None else -1
                except (ValueError, TypeError):
                    continue

                # Port 22 explicitly covered or port range covers 22
                if (
                    (fp <= 22 <= tp)
                    or (fp == 0 and tp == 0 and r.get("protocol") == "-1")
                    or (fp == -1 and tp == -1)
                ):
                    return self.create_finding(
                        resource=resource,
                        evidence={"from_port": fp, "to_port": tp, "cidr_blocks": cidrs},
                        evidence_text=f"Inbound rule opens port 22 (SSH) to public CIDR {cidrs}.",
                        severity=Severity.CRITICAL,
                        status=EvaluationStatus.CONFIRMED,
                    )
        return None


class SecurityGroupRDPExposureRule(TerraformRule):
    """Detects Security Group rules allowing RDP (port 3389) from the internet."""

    rule_id = "CS-TF-NET-002"
    name = "Security Group Ingress Exposes RDP (Port 3389) to Internet"
    description = (
        "Security group allows inbound traffic on port 3389 from 0.0.0.0/0 or ::/0."
    )
    severity = Severity.CRITICAL
    category = FindingCategory.NETWORK
    security_impact = (
        "Directly exposes Windows Remote Desktop Protocol (RDP) to credential stuffing, BlueKeep vulnerabilities, "
        "and internet-wide exploitation."
    )
    recommended_remediation = "Restrict port 3389 to a bastion host or corporate VPN, or connect via AWS Systems Manager Fleet Manager."
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (5.3)",
        "NIST 800-53 AC-17 Remote Access",
        "MITRE ATT&CK T1021.001 Remote Services: Remote Desktop Protocol",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        rules = extract_ingress_rules(resource)
        for r in rules:
            from_port = r.get("from_port")
            to_port = r.get("to_port")
            cidrs = r.get("cidr_blocks", []) or r.get("ipv6_cidr_blocks", [])

            if is_cidr_public(cidrs):
                try:
                    fp = int(from_port) if from_port is not None else -1
                    tp = int(to_port) if to_port is not None else -1
                except (ValueError, TypeError):
                    continue

                if (
                    (fp <= 3389 <= tp)
                    or (fp == 0 and tp == 0 and r.get("protocol") == "-1")
                    or (fp == -1 and tp == -1)
                ):
                    return self.create_finding(
                        resource=resource,
                        evidence={"from_port": fp, "to_port": tp, "cidr_blocks": cidrs},
                        evidence_text=f"Inbound rule opens port 3389 (RDP) to public CIDR {cidrs}.",
                        severity=Severity.CRITICAL,
                        status=EvaluationStatus.CONFIRMED,
                    )
        return None


class SecurityGroupAllTrafficExposureRule(TerraformRule):
    """Detects Security Group rules allowing all protocol traffic from 0.0.0.0/0."""

    rule_id = "CS-TF-NET-003"
    name = "Security Group Ingress Allows All Inbound Traffic"
    description = "Security group allows unrestricted ingress for all protocols and ports from 0.0.0.0/0."
    severity = Severity.HIGH
    category = FindingCategory.NETWORK
    security_impact = "Permits unmonitored network connections to any port running on instances associated with this security group."
    recommended_remediation = "Limit ingress rules to only the exact required application ports and source IP ranges."
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (5.1)",
        "AWS Well-Architected Reliability Pillar",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        rules = extract_ingress_rules(resource)
        for r in rules:
            protocol = str(r.get("protocol", "")).lower()
            from_port = r.get("from_port")
            to_port = r.get("to_port")
            cidrs = r.get("cidr_blocks", []) or r.get("ipv6_cidr_blocks", [])

            if is_cidr_public(cidrs):
                is_all_protocols = protocol in ["-1", "all"] or (
                    from_port == 0 and to_port == 65535
                )
                if is_all_protocols:
                    return self.create_finding(
                        resource=resource,
                        evidence={
                            "protocol": protocol,
                            "from_port": from_port,
                            "to_port": to_port,
                            "cidr_blocks": cidrs,
                        },
                        evidence_text="Inbound rule permits all protocols/ports (-1 or 0-65535) from open internet.",
                        severity=Severity.HIGH,
                        status=EvaluationStatus.CONFIRMED,
                    )
        return None


class SecurityGroupUnrestrictedEgressRule(TerraformRule):
    """Detects Security Group rules permitting unrestricted outbound access (0.0.0.0/0)."""

    rule_id = "CS-TF-NET-004"
    name = "Security Group Permits Unrestricted Outbound Traffic (0.0.0.0/0)"
    description = "Security group allows egress traffic to all destinations (0.0.0.0/0 or ::/0) across all protocols."
    severity = Severity.MEDIUM
    category = FindingCategory.NETWORK
    security_impact = (
        "Unrestricted egress allows compromised instances to establish command-and-control channels, "
        "download malicious payloads, and exfiltrate sensitive data without egress filtering."
    )
    recommended_remediation = (
        "Restrict outbound security group rules to specific known CIDRs, authorized VPC endpoints, "
        "or enforce egress inspection via AWS Network Firewall or NAT Gateway proxies."
    )
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (5.4)",
        "NIST SP 800-53 SC-7 Boundary Protection",
        "MITRE ATT&CK T1041 Exfiltration Over C2 Channel",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        rules = extract_egress_rules(resource)
        for r in rules:
            protocol = str(r.get("protocol", "")).lower()
            from_port = r.get("from_port")
            to_port = r.get("to_port")
            cidrs = r.get("cidr_blocks", []) or r.get("ipv6_cidr_blocks", [])

            if is_cidr_public(cidrs):
                is_all_protocols = (
                    protocol in ["-1", "all"]
                    or (from_port == 0 and to_port == 0)
                    or (from_port == 0 and to_port == 65535)
                )
                if is_all_protocols:
                    return self.create_finding(
                        resource=resource,
                        evidence={
                            "protocol": protocol,
                            "from_port": from_port,
                            "to_port": to_port,
                            "cidr_blocks": cidrs,
                        },
                        evidence_text="Outbound rule permits all egress traffic (0.0.0.0/0) without destination restrictions.",
                        severity=Severity.MEDIUM,
                        status=EvaluationStatus.CONFIRMED,
                    )
        return None
