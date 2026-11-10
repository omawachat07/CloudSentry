"""Identity and Access Management (IAM) security rules for Terraform."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional

import hcl2

from cloudsentry.core.models import (
    EvaluationStatus,
    FindingCategory,
    Severity,
    TerraformFinding,
)
from cloudsentry.terraform.parser import ParsedResource, clean_hcl_value
from cloudsentry.terraform.rules.base import TerraformRule

PRIV_ESCALATION_ACTIONS = {
    "iam:createaccesskey",
    "iam:attachuserpolicy",
    "iam:attachgrouppolicy",
    "iam:attachrolepolicy",
    "iam:putuserpolicy",
    "iam:putgrouppolicy",
    "iam:putrolepolicy",
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:passrole",
}


def parse_policy_document(raw_policy: Any) -> Optional[Dict[str, Any]]:
    """Normalizes policy json, dict, or string, including jsonencode(...) expressions."""
    if not raw_policy:
        return None
    if isinstance(raw_policy, dict):
        return raw_policy
    if isinstance(raw_policy, str):
        val = raw_policy.strip()
        # Check for jsonencode(...) wrapper
        m = re.search(r"jsonencode\((.*)\)", val, re.DOTALL)
        if m:
            inner = m.group(1).strip()
            try:
                res = hcl2.loads(f"obj = {inner}")
                cleaned = clean_hcl_value(res.get("obj"))
                if isinstance(cleaned, dict):
                    return cleaned
            except Exception:
                pass

        # Try standard JSON
        try:
            parsed_json = json.loads(val)
            if isinstance(parsed_json, dict):
                return parsed_json
            return None
        except Exception:
            return None
    return None


def get_policy_statements(resource: ParsedResource) -> List[Dict[str, Any]]:
    """Extracts statement list from various IAM resources."""
    iam_types = {
        "aws_iam_policy",
        "aws_iam_role_policy",
        "aws_iam_user_policy",
        "aws_iam_group_policy",
    }
    if resource.resource_type not in iam_types:
        return []

    raw_policy = resource.attributes.get("policy")
    parsed = parse_policy_document(raw_policy)
    if not parsed:
        return []
    stmts = parsed.get("Statement", [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    return [s for s in stmts if isinstance(s, dict)]


class IAMFullAdminAccessRule(TerraformRule):
    """Detects policies that grant full administrative privileges (Action: * on Resource: *)."""

    rule_id = "CS-TF-IAM-003"
    name = "IAM Policy Grants Full Administrator Privileges"
    description = (
        "IAM policy grants unrestricted '*' Action on '*' Resource with Effect 'Allow'."
    )
    severity = Severity.CRITICAL
    category = FindingCategory.IAM
    security_impact = (
        "Any principal with this policy attached obtains complete, unrestricted superuser control "
        "over the entire AWS account."
    )
    recommended_remediation = "Replace wildcard privileges with scoped actions adhering to the principle of least privilege."
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (1.16)",
        "NIST 800-53 AC-6 Least Privilege",
        "MITRE ATT&CK T1078 Valid Accounts",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        stmts = get_policy_statements(resource)
        for s in stmts:
            if s.get("Effect") != "Allow":
                continue
            act = s.get("Action", [])
            res = s.get("Resource", [])
            act_list = [act] if isinstance(act, str) else act
            res_list = [res] if isinstance(res, str) else res

            if "*" in act_list and "*" in res_list:
                return self.create_finding(
                    resource=resource,
                    evidence={"statement": s},
                    evidence_text="Statement grants Effect: Allow with Action: '*' and Resource: '*'.",
                    severity=Severity.CRITICAL,
                    status=EvaluationStatus.CONFIRMED,
                )
        return None


class IAMWildcardActionRule(TerraformRule):
    """Detects IAM policies that grant wildcard actions."""

    rule_id = "CS-TF-IAM-001"
    name = "IAM Policy Uses Wildcard Action"
    description = "IAM policy grants broad wildcard actions (e.g. '*' or service-level wildcards like 's3:*')."
    severity = Severity.HIGH
    category = FindingCategory.IAM
    security_impact = "Grants excessive permissions beyond operational necessity, increasing blast radius in the event of credential leakage."
    recommended_remediation = (
        "Enumerate specific, required API operations instead of broad wildcards."
    )
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (1.16)",
        "AWS Well-Architected Security Pillar - Identity & Access",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        stmts = get_policy_statements(resource)
        for s in stmts:
            if s.get("Effect") != "Allow":
                continue
            act = s.get("Action", [])
            res = s.get("Resource", [])
            act_list = [act] if isinstance(act, str) else act
            res_list = [res] if isinstance(res, str) else res

            # If it's full admin, CS-TF-IAM-003 covers it with CRITICAL severity
            if "*" in act_list and "*" in res_list:
                continue

            for a in act_list:
                if isinstance(a, str) and (a == "*" or a.endswith(":*")):
                    return self.create_finding(
                        resource=resource,
                        evidence={"action": a, "statement": s},
                        evidence_text=f"Statement contains wildcard action '{a}' with Effect: Allow.",
                        severity=Severity.HIGH,
                        status=EvaluationStatus.CONFIRMED,
                    )
        return None


class IAMWildcardResourceRule(TerraformRule):
    """Detects IAM policies that specify wildcard Resource: '*' for write/destructive actions."""

    rule_id = "CS-TF-IAM-002"
    name = "IAM Policy Uses Wildcard Resource"
    description = "IAM policy applies permissions to all resources without ARN scoping."
    severity = Severity.HIGH
    category = FindingCategory.IAM
    security_impact = "Allows modifications to resources across all environments, tenants, and accounts."
    recommended_remediation = (
        "Scope Resource ARNs to specific resource instances or paths."
    )
    references = [
        "AWS Well-Architected Security Pillar",
        "NIST 800-53 AC-3 Access Enforcement",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        stmts = get_policy_statements(resource)
        for s in stmts:
            if s.get("Effect") != "Allow":
                continue
            act = s.get("Action", [])
            res = s.get("Resource", [])
            act_list = [act] if isinstance(act, str) else act
            res_list = [res] if isinstance(res, str) else res

            # Exclude full admin since CS-TF-IAM-003 handles it
            if "*" in act_list and "*" in res_list:
                continue

            if "*" in res_list:
                # Check if actions are not strictly read-only (ignoring service prefixes like ec2: or s3:)
                write_actions = []
                for a in act_list:
                    if not isinstance(a, str):
                        continue
                    action_part = a.split(":")[-1] if ":" in a else a
                    action_lower = action_part.lower()
                    if (
                        action_lower.startswith("describe")
                        or action_lower.startswith("get")
                        or action_lower.startswith("list")
                    ):
                        continue
                    write_actions.append(a)

                if write_actions:
                    return self.create_finding(
                        resource=resource,
                        evidence={"actions": write_actions, "resource": "*"},
                        evidence_text=f"Statement grants write/modification actions against Resource: '*': {', '.join(write_actions)}.",
                        severity=Severity.HIGH,
                        status=EvaluationStatus.CONFIRMED,
                    )
        return None


class IAMPrivilegeEscalationRule(TerraformRule):
    """Detects IAM policies granting dangerous privilege escalation permissions."""

    rule_id = "CS-TF-IAM-004"
    name = "IAM Policy Grants Potential Privilege Escalation Permissions"
    description = "Policy allows actions such as CreateAccessKey, AttachUserPolicy, or PutUserPolicy which allow self-elevation."
    severity = Severity.HIGH
    category = FindingCategory.IAM
    security_impact = (
        "An identity possessing these permissions can grant itself administrator rights or forge "
        "new credentials to bypass access controls."
    )
    recommended_remediation = (
        "Remove privilege escalation actions or attach a strict Permission Boundary."
    )
    references = [
        "Rhino Security Labs - AWS IAM Privilege Escalation Paths",
        "MITRE ATT&CK T1098 Account Manipulation",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        stmts = get_policy_statements(resource)
        for s in stmts:
            if s.get("Effect") != "Allow":
                continue
            act = s.get("Action", [])
            act_list = [act] if isinstance(act, str) else act

            matched_actions = []
            for a in act_list:
                if isinstance(a, str) and a.lower() in PRIV_ESCALATION_ACTIONS:
                    matched_actions.append(a)

            if matched_actions:
                return self.create_finding(
                    resource=resource,
                    evidence={
                        "privilege_escalation_actions": matched_actions,
                        "statement": s,
                    },
                    evidence_text=f"Policy contains privilege escalation actions: {', '.join(matched_actions)}.",
                    severity=Severity.HIGH,
                    status=EvaluationStatus.CONFIRMED,
                )
        return None


class IAMOverlyPermissiveTrustPolicyRule(TerraformRule):
    """Detects IAM roles with trust relationships allowing assume role from any external principal ('*')."""

    rule_id = "CS-TF-IAM-005"
    name = "IAM Role Trust Policy Allows Unrestricted Assumption (*)"
    description = "IAM role assume_role_policy grants sts:AssumeRole to '*' or any AWS account without conditions."
    severity = Severity.CRITICAL
    category = FindingCategory.IAM
    security_impact = (
        "Allows arbitrary external AWS principals or anonymous callers to assume the role and inherit "
        "all associated IAM permissions and cloud access."
    )
    recommended_remediation = (
        "Restrict Principal in assume_role_policy to specific trusted account ARNs or SAML/OIDC providers, "
        "and enforce ExternalId or aws:PrincipalArn condition keys."
    )
    references = [
        "CIS AWS Foundations Benchmark v1.4.0 (1.16)",
        "AWS IAM Best Practices - Grant Least Privilege",
        "MITRE ATT&CK T1078.004 Valid Accounts: Cloud Accounts",
    ]

    def evaluate(
        self, resource: ParsedResource, all_resources: List[ParsedResource]
    ) -> Optional[TerraformFinding]:
        if resource.resource_type != "aws_iam_role":
            return None

        raw_policy = resource.attributes.get("assume_role_policy")
        if not raw_policy:
            return None

        policy_doc = parse_policy_document(raw_policy)
        if not policy_doc and resource.is_unresolved:
            return self.create_finding(
                resource=resource,
                evidence={"raw_policy": str(raw_policy)},
                evidence_text="Unable to fully evaluate this expression.",
                severity=Severity.MEDIUM,
                status=EvaluationStatus.UNKNOWN,
                custom_explanation="Unable to fully evaluate this expression.",
            )

        if not policy_doc:
            return None

        stmts = policy_doc.get("Statement", [])
        if isinstance(stmts, dict):
            stmts = [stmts]

        for s in stmts:
            if s.get("Effect") != "Allow":
                continue

            actions = s.get("Action", [])
            act_list = [actions] if isinstance(actions, str) else actions
            has_assume = any(
                isinstance(a, str) and (a.lower() in ("sts:assumerole", "sts:*", "*"))
                for a in act_list
            )
            if not has_assume:
                continue

            principal = s.get("Principal", {})
            condition = s.get("Condition")

            # Check if principal is wildcard
            is_wildcard_principal = False
            if principal == "*":
                is_wildcard_principal = True
            elif isinstance(principal, dict):
                aws_p = principal.get("AWS", [])
                aws_list = [aws_p] if isinstance(aws_p, str) else aws_p
                if any(p == "*" for p in aws_list):
                    is_wildcard_principal = True

            if is_wildcard_principal and not condition:
                return self.create_finding(
                    resource=resource,
                    evidence={"statement": s, "principal": principal},
                    evidence_text="Role trust policy grants 'sts:AssumeRole' to Principal '*' without Condition.",
                    severity=Severity.CRITICAL,
                    status=EvaluationStatus.CONFIRMED,
                )

        return None
