"""Detection rules for Security Group modifications in CloudTrail."""

from __future__ import annotations

from typing import Any, Dict, List

from cloudsentry.cloudtrail.normalizer import CloudTrailNormalizer
from cloudsentry.core.models import (
    AlertType,
    CloudTrailRecord,
    Confidence,
    DetectionAlert,
    Severity,
)
from cloudsentry.detection.rules.base import DetectionRule


def check_ip_permissions_for_admin_exposure(
    ip_perms: List[Dict[str, Any]],
) -> List[str]:
    """Inspects ipPermissions list for public exposure of ports 22, 3389, or all."""
    exposures = []
    for perm in ip_perms:
        if not isinstance(perm, dict):
            continue

        # Check IP ranges
        ip_ranges = perm.get("ipRanges", {})
        items = []
        if isinstance(ip_ranges, dict) and "items" in ip_ranges:
            items = ip_ranges["items"]
        elif isinstance(ip_ranges, list):
            items = ip_ranges

        is_open = False
        for it in items:
            cidr = it.get("cidrIp") if isinstance(it, dict) else str(it)
            if cidr in ["0.0.0.0/0", "::/0"]:
                is_open = True
                break

        if is_open:
            from_port = perm.get("fromPort")
            to_port = perm.get("toPort")
            ip_proto = str(perm.get("ipProtocol", "")).lower()

            if ip_proto == "-1":
                exposures.append("All Traffic (-1)")
            elif from_port is not None and to_port is not None:
                try:
                    fp = int(from_port)
                    tp = int(to_port)
                    if fp <= 22 <= tp:
                        exposures.append(f"Port 22 (SSH) [{fp}-{tp}]")
                    if fp <= 3389 <= tp:
                        exposures.append(f"Port 3389 (RDP) [{fp}-{tp}]")
                except (ValueError, TypeError):
                    pass
    return exposures


class SecurityGroupOpenIngressActivityRule(DetectionRule):
    """Detects AuthorizeSecurityGroupIngress calls opening ports 22 or 3389 to 0.0.0.0/0."""

    rule_id = "CS-CT-NET-001"
    name = "Security Group Ingress Opened to Internet"
    description = "CloudTrail event indicates a security group was modified to allow inbound traffic from 0.0.0.0/0 on sensitive ports."
    severity = Severity.CRITICAL
    alert_type = AlertType.CONFIRMED_EXPOSURE
    mitre_technique = "T1562.007: Impair Defenses: Disable Cloud Security Tools"
    mitre_tactic = "Persistence / Defense Evasion"
    remediation = (
        "Revoke the unauthorized ingress rule via RevokeSecurityGroupIngress, and audit any instances "
        "attached to this security group."
    )
    confidence = Confidence.HIGH
    limitations = "Analyzes requestParameters for ipPermissions structure standard in AWS EC2 API."

    def evaluate(self, records: List[CloudTrailRecord]) -> List[DetectionAlert]:
        alerts = []
        for r in records:
            if CloudTrailNormalizer.is_failed_call(r):
                continue

            if r.event_name == "AuthorizeSecurityGroupIngress":
                params = r.request_parameters
                group_id = params.get("groupId") or "UnknownSecurityGroup"

                # Check ipPermissions
                perms = params.get("ipPermissions", {})
                perm_items = []
                if isinstance(perms, dict) and "items" in perms:
                    perm_items = perms["items"]
                elif isinstance(perms, list):
                    perm_items = perms

                exposures = check_ip_permissions_for_admin_exposure(perm_items)

                # If not found in ipPermissions, check top-level requestParameters
                if not exposures:
                    cidr_ip = params.get("cidrIp")
                    from_p = params.get("fromPort")
                    to_p = params.get("toPort")
                    if (
                        cidr_ip in ["0.0.0.0/0", "::/0"]
                        and from_p is not None
                        and to_p is not None
                    ):
                        try:
                            f_val = int(from_p)
                            t_val = int(to_p)
                            if f_val <= 22 <= t_val:
                                exposures.append("Port 22 (SSH)")
                            if f_val <= 3389 <= t_val:
                                exposures.append("Port 3389 (RDP)")
                        except (ValueError, TypeError):
                            pass

                if exposures:
                    has_known_caller = CloudTrailNormalizer.has_known_principal(r)
                    principal = CloudTrailNormalizer.get_effective_principal(r)
                    ident_type = CloudTrailNormalizer.get_identity_type(r)
                    caller_desc = (
                        f"Principal '{principal}'"
                        if has_known_caller
                        else f"Caller (Identity Type: '{ident_type}', identity details Unavailable)"
                    )
                    rule_conf = (
                        Confidence.HIGH if has_known_caller else Confidence.MEDIUM
                    )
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
                    alerts.append(
                        self.create_alert(
                            title=f"Security Group '{group_id}' Opened to 0.0.0.0/0",
                            explanation=(
                                f"{caller_desc} authorized inbound ingress "
                                f"on security group '{group_id}' exposing: {', '.join(exposures)} to the public internet."
                            ),
                            supporting_event_ids=[r.event_id],
                            affected_resources=[str(group_id)],
                            alert_type=AlertType.CONFIRMED_EXPOSURE,
                            severity=Severity.CRITICAL,
                            confidence=rule_conf,
                            limitations=self.limitations + attr_lim + ts_lim,
                        )
                    )

        return alerts
