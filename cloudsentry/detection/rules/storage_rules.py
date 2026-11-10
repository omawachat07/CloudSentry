"""Detection rules for S3 storage exposure events in CloudTrail."""

from __future__ import annotations

import json
import urllib.parse
from typing import Any, Dict, List, Optional

from cloudsentry.cloudtrail.normalizer import CloudTrailNormalizer
from cloudsentry.core.models import (
    AlertType,
    CloudTrailRecord,
    Confidence,
    DetectionAlert,
    Severity,
)
from cloudsentry.detection.rules.base import DetectionRule


class S3PublicExposureActivityRule(DetectionRule):
    """Detects API calls that grant public access to S3 buckets or remove public access blocks."""

    rule_id = "CS-CT-S3-001"
    name = "S3 Storage Public Exposure Modification"
    description = "A CloudTrail event indicates modification of an S3 bucket policy or ACL granting public internet access."
    severity = Severity.CRITICAL
    alert_type = AlertType.CONFIRMED_EXPOSURE
    mitre_technique = "T1530: Data from Cloud Storage Object"
    mitre_tactic = "Exfiltration / Initial Access"
    remediation = (
        "Immediately restore restrictive bucket policy or ACL, re-enable S3 Block Public Access, "
        "and audit S3 access logs for unauthorized object downloads."
    )
    confidence = Confidence.HIGH
    limitations = "Requires requestParameters or responseElements in CloudTrail event to inspect policy syntax."

    @staticmethod
    def _extract_policy_dict(params: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """Extracts and parses policy dictionary from various CloudTrail request parameter forms."""
        candidate: Any = None
        for key in ("bucketPolicy", "policy", "Policy", "BucketPolicy"):
            if key in params:
                candidate = params[key]
                break

        if candidate is None:
            if "Statement" in params:
                return params
            return None

        if isinstance(candidate, dict):
            return candidate

        if isinstance(candidate, str):
            s = candidate.strip()
            if not s:
                return None
            if "%" in s:
                try:
                    unquoted = urllib.parse.unquote(s)
                    parsed = json.loads(unquoted)
                    if isinstance(parsed, dict):
                        return parsed
                except Exception:
                    pass
            try:
                parsed = json.loads(s)
                if isinstance(parsed, dict):
                    return parsed
            except Exception:
                return None

        return None

    @staticmethod
    def _is_wildcard_principal(principal: Any) -> bool:
        """Evaluates whether an IAM/S3 Principal expression grants public wildcard access."""
        if principal == "*":
            return True
        if isinstance(principal, list):
            return any(
                item == "*" or (isinstance(item, dict) and item.get("AWS") == "*")
                for item in principal
            )
        if isinstance(principal, dict):
            aws_val = principal.get("AWS")
            if aws_val == "*":
                return True
            if isinstance(aws_val, list) and "*" in aws_val:
                return True
        return False

    def evaluate(self, records: List[CloudTrailRecord]) -> List[DetectionAlert]:
        alerts = []
        for r in records:
            if CloudTrailNormalizer.is_failed_call(r):
                continue

            event_name = r.event_name
            params = r.request_parameters
            bucket_name = params.get("bucketName") or (
                r.resources[0].get("ARN", "") if r.resources else "UnknownBucket"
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
            attribution_limitation = (
                ""
                if has_known_caller
                else " Caller identity could not be definitively attributed because userIdentity lacks userName, ARN, and principalId."
            )
            ts_limitation = (
                ""
                if r.timestamp_valid
                else " Event timestamp is unavailable/invalid; excluded from time-based sequence correlation."
            )

            # 1. PutBucketPolicy
            if event_name == "PutBucketPolicy":
                policy_dict = self._extract_policy_dict(params)
                if policy_dict:
                    stmts = policy_dict.get("Statement", [])
                    if isinstance(stmts, dict):
                        stmts = [stmts]
                    if not isinstance(stmts, list):
                        stmts = []

                    has_public_allow = False
                    for s in stmts:
                        if not isinstance(s, dict):
                            continue
                        if s.get("Effect") == "Allow" and self._is_wildcard_principal(
                            s.get("Principal")
                        ):
                            has_public_allow = True
                            break

                    if has_public_allow:
                        alerts.append(
                            self.create_alert(
                                title=f"Public S3 Bucket Policy Applied to '{bucket_name}'",
                                explanation=(
                                    f"{caller_desc} executed PutBucketPolicy "
                                    f"on bucket '{bucket_name}' granting unrestricted access to wildcard Principal '*'."
                                ),
                                supporting_event_ids=[r.event_id],
                                affected_resources=[str(bucket_name)],
                                alert_type=AlertType.CONFIRMED_EXPOSURE,
                                severity=Severity.CRITICAL,
                                confidence=rule_conf,
                                limitations=self.limitations
                                + attribution_limitation
                                + ts_limitation,
                            )
                        )

            # 2. PutBucketAcl
            elif event_name == "PutBucketAcl":
                acl_header = params.get("x-amz-acl")
                acp = params.get("AccessControlPolicy", {})
                is_public_acl = False

                if acl_header in ["public-read", "public-read-write"]:
                    is_public_acl = True

                if isinstance(acp, dict):
                    grants = acp.get("Grants", [])
                    for g in grants:
                        grantee = g.get("Grantee", {})
                        uri = grantee.get("URI", "")
                        if "AllUsers" in uri or "AuthenticatedUsers" in uri:
                            is_public_acl = True
                            break

                if is_public_acl:
                    alerts.append(
                        self.create_alert(
                            title=f"Public S3 ACL Applied to '{bucket_name}'",
                            explanation=(
                                f"{caller_desc} executed PutBucketAcl "
                                f"setting a public ACL on bucket '{bucket_name}'."
                            ),
                            supporting_event_ids=[r.event_id],
                            affected_resources=[str(bucket_name)],
                            alert_type=AlertType.CONFIRMED_EXPOSURE,
                            severity=Severity.HIGH,
                            confidence=rule_conf,
                            limitations=self.limitations
                            + attribution_limitation
                            + ts_limitation,
                        )
                    )

            # 3. DeletePublicAccessBlock
            elif event_name == "DeletePublicAccessBlock":
                alerts.append(
                    self.create_alert(
                        title=f"S3 Public Access Block Removed from '{bucket_name}'",
                        explanation=(
                            f"{caller_desc} executed DeletePublicAccessBlock "
                            f"removing protective controls from bucket '{bucket_name}'."
                        ),
                        supporting_event_ids=[r.event_id],
                        affected_resources=[str(bucket_name)],
                        alert_type=AlertType.SUSPICIOUS_ACTIVITY,
                        severity=Severity.HIGH,
                        confidence=rule_conf,
                        limitations=self.limitations
                        + attribution_limitation
                        + ts_limitation,
                    )
                )

        return alerts
