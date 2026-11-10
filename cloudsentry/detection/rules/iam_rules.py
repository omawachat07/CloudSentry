"""Detection rules for IAM privilege modifications and credential creation in CloudTrail."""

from __future__ import annotations

import json
from typing import List

from cloudsentry.cloudtrail.normalizer import CloudTrailNormalizer
from cloudsentry.core.models import (
    AlertType,
    CloudTrailRecord,
    Confidence,
    DetectionAlert,
    Severity,
)
from cloudsentry.detection.rules.base import DetectionRule


class IAMPolicyElevationActivityRule(DetectionRule):
    """Detects creation or attachment of policies granting wildcard or administrative access."""

    rule_id = "CS-CT-IAM-001"
    name = "IAM Policy Modification Granting Broad Permissions"
    description = "CloudTrail event reveals attachment or inline creation of high-privilege IAM policies."
    severity = Severity.HIGH
    alert_type = AlertType.SUSPICIOUS_ACTIVITY
    mitre_technique = "T1098: Account Manipulation"
    mitre_tactic = "Persistence / Privilege Escalation"
    remediation = (
        "Review the target identity's operational need for elevated permissions, "
        "detach the administrative policy if unauthorized, and review recent activity for the principal."
    )
    confidence = Confidence.HIGH
    limitations = "Flags AdministratorAccess attachments and policies with wildcard Statement Action/Resource."

    def evaluate(self, records: List[CloudTrailRecord]) -> List[DetectionAlert]:
        alerts = []
        for r in records:
            if CloudTrailNormalizer.is_failed_call(r):
                continue

            event_name = r.event_name
            params = r.request_parameters
            target_identity = (
                params.get("userName") or params.get("roleName") or "UnknownTarget"
            )

            has_known_caller = CloudTrailNormalizer.has_known_principal(r)
            principal = CloudTrailNormalizer.get_effective_principal(r)
            ident_type = CloudTrailNormalizer.get_identity_type(r)
            caller_desc = (
                f"Principal '{principal}'"
                if has_known_caller
                else f"Caller (Identity Type: '{ident_type}', identity details Unavailable)"
            )
            rule_conf = Confidence.HIGH if has_known_caller else Confidence.MEDIUM
            attr_lim = (
                ""
                if has_known_caller
                else " Caller identity could not be definitively attributed because userIdentity lacks userName, ARN, and principalId."
            )
            ts_lim = (
                ""
                if r.timestamp_valid
                else " Event timestamp is unavailable/invalid; excluded from time-based sequence correlation."
            )

            # 1. AttachUserPolicy / AttachRolePolicy
            if event_name in [
                "AttachUserPolicy",
                "AttachRolePolicy",
                "AttachGroupPolicy",
            ]:
                policy_arn = params.get("policyArn", "")
                if (
                    "AdministratorAccess" in policy_arn
                    or "PowerUserAccess" in policy_arn
                    or "IAMFullAccess" in policy_arn
                ):
                    alerts.append(
                        self.create_alert(
                            title=f"High-Privilege Policy Attached to '{target_identity}'",
                            explanation=(
                                f"{caller_desc} attached privileged policy "
                                f"'{policy_arn}' to '{target_identity}'."
                            ),
                            supporting_event_ids=[r.event_id],
                            affected_resources=[str(target_identity), str(policy_arn)],
                            alert_type=AlertType.SUSPICIOUS_ACTIVITY,
                            severity=Severity.HIGH,
                            confidence=rule_conf,
                            limitations=self.limitations + attr_lim + ts_lim,
                        )
                    )

            # 2. PutUserPolicy / PutRolePolicy / CreatePolicy / CreatePolicyVersion
            elif event_name in [
                "PutUserPolicy",
                "PutRolePolicy",
                "PutGroupPolicy",
                "CreatePolicy",
                "CreatePolicyVersion",
            ]:
                raw_doc = params.get("policyDocument")
                if raw_doc:
                    doc = raw_doc if isinstance(raw_doc, dict) else None
                    if isinstance(raw_doc, str):
                        try:
                            doc = json.loads(raw_doc)
                        except Exception:
                            pass

                    if doc:
                        stmts = doc.get("Statement", [])
                        if isinstance(stmts, dict):
                            stmts = [stmts]
                        for s in stmts:
                            act = s.get("Action", [])
                            res = s.get("Resource", [])
                            act_list = [act] if isinstance(act, str) else act
                            res_list = [res] if isinstance(res, str) else res

                            if (
                                s.get("Effect") == "Allow"
                                and "*" in act_list
                                and "*" in res_list
                            ):
                                alerts.append(
                                    self.create_alert(
                                        title=f"Full Admin Inline Policy Created for '{target_identity}'",
                                        explanation=(
                                            f"{caller_desc} executed {event_name} "
                                            f"granting Action '*' on Resource '*' to '{target_identity}'."
                                        ),
                                        supporting_event_ids=[r.event_id],
                                        affected_resources=[str(target_identity)],
                                        alert_type=AlertType.SUSPICIOUS_ACTIVITY,
                                        severity=Severity.HIGH,
                                        confidence=rule_conf,
                                        limitations=self.limitations
                                        + attr_lim
                                        + ts_lim,
                                    )
                                )
                                break
        return alerts


class SuspiciousAccessKeyCreationRule(DetectionRule):
    """Detects creation of new IAM Access Keys, identifying persistence mechanisms."""

    rule_id = "CS-CT-IAM-002"
    name = "IAM Access Key Created"
    description = "CloudTrail event records creation of a new persistent access key."
    severity = Severity.MEDIUM
    alert_type = AlertType.SUSPICIOUS_ACTIVITY
    mitre_technique = "T1098.001: Additional Cloud Credentials"
    mitre_tactic = "Persistence"
    remediation = (
        "Verify with the user whether this access key was legitimately requested. "
        "If unrecognized, immediately deactivate and delete the access key in IAM."
    )
    confidence = Confidence.HIGH
    limitations = "Access key creation is a standard administrative task; alert represents an observed indicator requiring contextual correlation."

    def evaluate(self, records: List[CloudTrailRecord]) -> List[DetectionAlert]:
        alerts = []
        for r in records:
            if CloudTrailNormalizer.is_failed_call(r):
                continue

            if r.event_name == "CreateAccessKey":
                params = r.request_parameters
                has_known_caller = CloudTrailNormalizer.has_known_principal(r)
                caller = CloudTrailNormalizer.get_effective_principal(r)
                ident_type = CloudTrailNormalizer.get_identity_type(r)
                caller_desc = (
                    f"Principal '{caller}'"
                    if has_known_caller
                    else f"Caller (Identity Type: '{ident_type}', identity details Unavailable)"
                )
                target_user = params.get("userName") or caller

                # Higher severity if created by Root or created for another user
                is_cross_user = target_user != caller
                is_root = r.user_identity.get("type") == "Root"

                severity = (
                    Severity.HIGH if (is_cross_user or is_root) else Severity.MEDIUM
                )
                attr_lim = (
                    ""
                    if has_known_caller
                    else " Caller identity could not be definitively attributed because userIdentity lacks userName, ARN, and principalId."
                )
                rule_conf = Confidence.HIGH if has_known_caller else Confidence.MEDIUM
                explanation = (
                    f"{caller_desc} generated a new IAM access key for '{target_user}'. "
                    + (
                        "(Cross-user credential generation detected)"
                        if is_cross_user
                        else ""
                    )
                    + ("(Created using Root account credentials!)" if is_root else "")
                )

                ts_lim = (
                    ""
                    if r.timestamp_valid
                    else " Event timestamp is unavailable/invalid; excluded from time-based sequence correlation."
                )
                alerts.append(
                    self.create_alert(
                        title=f"Access Key Generated for '{target_user}'",
                        explanation=explanation.strip(),
                        supporting_event_ids=[r.event_id],
                        affected_resources=[str(target_user)],
                        alert_type=AlertType.SUSPICIOUS_ACTIVITY,
                        severity=severity,
                        confidence=rule_conf,
                        limitations=self.limitations + attr_lim + ts_lim,
                    )
                )

        return alerts
