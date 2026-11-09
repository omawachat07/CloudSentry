"""Correlation engine bridging preventive Terraform findings and detective CloudTrail events."""

from __future__ import annotations

from typing import List

from cloudsentry.cloudtrail.normalizer import CloudTrailNormalizer
from cloudsentry.core.models import (
    CloudTrailRecord,
    Confidence,
    CorrelatedFinding,
    DetectionAlert,
    TerraformFinding,
)


class FindingCorrelator:
    """Correlates static Terraform configuration findings with dynamic CloudTrail audit trails."""

    def correlate(
        self,
        tf_findings: List[TerraformFinding],
        ct_alerts: List[DetectionAlert],
        ct_records: List[CloudTrailRecord],
    ) -> List[CorrelatedFinding]:
        """Performs strict, evidence-based correlation between preventative findings and audit logs."""
        correlated_results: List[CorrelatedFinding] = []

        # Index records by event_id for fast lookup
        record_map = {r.event_id: r for r in ct_records}

        for tf in tf_findings:
            matching_alerts: List[DetectionAlert] = []
            matching_records: List[CloudTrailRecord] = []
            correlation_type = "NONE"
            explanation_parts = []

            # Extract resource identifiers from Terraform finding
            r_name = tf.resource_name.lower()
            r_name_norm = r_name.replace("_", "-")
            ev_bucket = str(tf.evidence.get("bucket", "")).lower()
            ev_bucket_norm = ev_bucket.replace("_", "-")

            # Check matching against CloudTrail alerts
            for alert in ct_alerts:
                is_match = False
                for aff_res in alert.affected_resources:
                    clean_res = str(aff_res).lower()
                    clean_res_norm = clean_res.replace("_", "-")
                    # Check if bucket name or resource name genuinely matches
                    if (
                        (
                            r_name
                            and (r_name in clean_res or r_name_norm in clean_res_norm)
                        )
                        or (
                            ev_bucket
                            and (
                                ev_bucket in clean_res
                                or ev_bucket_norm in clean_res_norm
                            )
                        )
                        or (clean_res in tf.affected_resource.lower())
                    ):
                        is_match = True
                        break

                # Also match by rule domain if identifiers align
                if is_match:
                    matching_alerts.append(alert)
                    for eid in alert.supporting_event_ids:
                        if (
                            eid in record_map
                            and record_map[eid] not in matching_records
                        ):
                            matching_records.append(record_map[eid])

            # Also check raw records directly for exact resource mentions
            for r in ct_records:
                if r in matching_records:
                    continue
                res_names = [
                    n.lower()
                    for n in CloudTrailNormalizer.extract_affected_resource_names(r)
                ]
                if any(
                    (r_name and r_name in rn)
                    or (ev_bucket and ev_bucket in rn)
                    or (rn in tf.affected_resource.lower())
                    for rn in res_names
                ):
                    matching_records.append(r)

            if matching_alerts:
                correlation_type = "CONFIRMED_RESOURCE_MATCH"
                alert_titles = ", ".join(f"'{a.title}'" for a in matching_alerts)
                explanation_parts.append(
                    f"Strong correlation: The static misconfiguration in {tf.affected_resource} is directly backed "
                    f"by {len(matching_alerts)} active CloudTrail detection(s): {alert_titles}."
                )
            elif matching_records:
                correlation_type = "RELATED_ACTIVITY_OBSERVED"
                explanation_parts.append(
                    f"Contextual activity: {len(matching_records)} audit event(s) observed interacting with resource "
                    f"'{tf.resource_name}', but no alert threshold was breached."
                )
            else:
                correlation_type = "NONE"
                explanation_parts.append(
                    f"No runtime audit events were observed in the provided log sample for resource '{tf.resource_name}'. "
                    f"Finding is preventative-only."
                )

            correlated_results.append(
                CorrelatedFinding(
                    terraform_finding=tf,
                    cloudtrail_alerts=matching_alerts,
                    supporting_events=matching_records,
                    correlation_type=correlation_type,
                    correlation_explanation=" ".join(explanation_parts),
                    confidence=Confidence.HIGH
                    if correlation_type != "NONE"
                    else Confidence.MEDIUM,
                )
            )

        return correlated_results
