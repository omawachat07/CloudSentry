"""Detection rules for S3 storage exposure events in CloudTrail."""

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

            # 1. PutBucketPolicy
            if event_name == "PutBucketPolicy":
                policy_raw = params.get("bucketPolicy")
                if policy_raw:
                    policy_dict = policy_raw if isinstance(policy_raw, dict) else None
                    if isinstance(policy_raw, str):
                        try:
                            policy_dict = json.loads(policy_raw)
                        except Exception:
                            pass

                    if policy_dict:
                        stmts = policy_dict.get("Statement", [])
                        if isinstance(stmts, dict):
                            stmts = [stmts]
                        for s in stmts:
                            p = s.get("Principal")
                            if s.get("Effect") == "Allow" and (
                                p == "*"
                                or (isinstance(p, dict) and p.get("AWS") == "*")
                            ):
                                alerts.append(
                                    self.create_alert(
                                        title=f"Public S3 Bucket Policy Applied to '{bucket_name}'",
                                        explanation=(
                                            f"Principal '{CloudTrailNormalizer.get_effective_principal(r)}' executed PutBucketPolicy "
                                            f"on bucket '{bucket_name}' granting unrestricted access to Principal '*'."
                                        ),
                                        supporting_event_ids=[r.event_id],
                                        affected_resources=[str(bucket_name)],
                                        alert_type=AlertType.CONFIRMED_EXPOSURE,
                                        severity=Severity.CRITICAL,
                                    )
                                )
                                break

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
                                f"Principal '{CloudTrailNormalizer.get_effective_principal(r)}' executed PutBucketAcl "
                                f"setting a public ACL on bucket '{bucket_name}'."
                            ),
                            supporting_event_ids=[r.event_id],
                            affected_resources=[str(bucket_name)],
                            alert_type=AlertType.CONFIRMED_EXPOSURE,
                            severity=Severity.HIGH,
                        )
                    )

            # 3. DeletePublicAccessBlock
            elif event_name == "DeletePublicAccessBlock":
                alerts.append(
                    self.create_alert(
                        title=f"S3 Public Access Block Removed from '{bucket_name}'",
                        explanation=(
                            f"Principal '{CloudTrailNormalizer.get_effective_principal(r)}' executed DeletePublicAccessBlock "
                            f"removing protective controls from bucket '{bucket_name}'."
                        ),
                        supporting_event_ids=[r.event_id],
                        affected_resources=[str(bucket_name)],
                        alert_type=AlertType.SUSPICIOUS_ACTIVITY,
                        severity=Severity.HIGH,
                    )
                )

        return alerts
