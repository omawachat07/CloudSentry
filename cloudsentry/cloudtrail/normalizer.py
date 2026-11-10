"""Utilities for normalizing, enriching, and indexing CloudTrail records."""

from __future__ import annotations

from typing import List, Set

from cloudsentry.core.models import CloudTrailRecord


class CloudTrailNormalizer:
    """Enriches and filters normalized CloudTrail records."""

    @staticmethod
    def get_effective_principal(record: CloudTrailRecord) -> str:
        """Returns the most specific human or machine identity identifier available, or 'Unavailable'."""
        if record.user_name:
            return record.user_name
        if record.arn:
            return record.arn
        if record.principal_id:
            return record.principal_id
        return "Unavailable"

    @staticmethod
    def get_identity_type(record: CloudTrailRecord) -> str:
        """Returns the user identity type if present in the event, or 'Unknown'."""
        return str(record.user_identity.get("type", "Unknown"))

    @staticmethod
    def has_known_principal(record: CloudTrailRecord) -> bool:
        """Returns True if a specific username, ARN, or principalId is available."""
        return bool(record.user_name or record.arn or record.principal_id)

    @staticmethod
    def extract_affected_resource_names(record: CloudTrailRecord) -> List[str]:
        """Extracts resource names/identifiers from CloudTrail event resources or requestParameters."""
        res_names: Set[str] = set()

        for res in record.resources:
            arn = res.get("ARN")
            if arn:
                res_names.add(arn)
                # If S3 or IAM, also extract the short name
                if ":s3:::" in arn:
                    res_names.add(arn.split(":s3:::")[-1])
                elif ":policy/" in arn or ":user/" in arn or ":role/" in arn:
                    res_names.add(arn.split("/")[-1])

        rp = record.request_parameters
        if "bucketName" in rp:
            res_names.add(str(rp["bucketName"]))
        if "policyName" in rp:
            res_names.add(str(rp["policyName"]))
        if "userName" in rp:
            res_names.add(str(rp["userName"]))
        if "roleName" in rp:
            res_names.add(str(rp["roleName"]))
        if "groupId" in rp:
            res_names.add(str(rp["groupId"]))
        if "groupName" in rp:
            res_names.add(str(rp["groupName"]))

        return sorted(list(res_names))

    @staticmethod
    def is_failed_call(record: CloudTrailRecord) -> bool:
        """Returns True if the API call resulted in an error code (AccessDenied, etc.)."""
        return bool(record.error_code)
