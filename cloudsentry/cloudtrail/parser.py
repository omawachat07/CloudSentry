"""AWS CloudTrail JSON parser with schema normalization, UTC conversion, and deduplication."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

from dateutil import parser as dt_parser

from cloudsentry.core.exceptions import CloudTrailParseError
from cloudsentry.core.models import CloudTrailRecord


def parse_timestamp_to_utc(ts_str: Any) -> datetime:
    """Parses arbitrary ISO 8601 timestamp string into timezone-aware UTC datetime."""
    if isinstance(ts_str, datetime):
        if ts_str.tzinfo is None:
            return ts_str.replace(tzinfo=timezone.utc)
        return ts_str.astimezone(timezone.utc)

    if not isinstance(ts_str, str) or not ts_str.strip():
        # Fallback to UTC epoch if missing, never fabricate arbitrary dates
        raise ValueError("Missing or invalid timestamp string")

    parsed_dt = dt_parser.parse(ts_str)
    if parsed_dt.tzinfo is None:
        parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
    else:
        parsed_dt = parsed_dt.astimezone(timezone.utc)
    return parsed_dt


class CloudTrailParser:
    """Parser for AWS CloudTrail JSON records from strings, files, or collections."""

    def parse_string(self, content: str, source_name: str = "inline.json") -> List[CloudTrailRecord]:
        """Parses CloudTrail JSON content from a string."""
        if not content or not content.strip():
            return []

        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            raise CloudTrailParseError(
                f"Malformed JSON in '{source_name}': {e.msg} at line {e.lineno}, col {e.colno}",
                source_file=source_name,
                line=e.lineno,
            ) from e

        raw_records = []
        if isinstance(data, dict):
            if "Records" in data and isinstance(data["Records"], list):
                raw_records = data["Records"]
            else:
                # Single record object
                raw_records = [data]
        elif isinstance(data, list):
            raw_records = data
        else:
            raise CloudTrailParseError(
                f"Invalid CloudTrail root structure in '{source_name}'. Expected JSON Object or Array.",
                source_file=source_name,
            )

        records: List[CloudTrailRecord] = []
        seen_event_ids = set()

        for idx, item in enumerate(raw_records):
            if not isinstance(item, dict):
                continue

            event_id = item.get("eventID") or f"synthetic-id-{idx}"
            if event_id in seen_event_ids:
                # Deduplicate identical eventIDs
                continue
            seen_event_ids.add(event_id)

            raw_time = item.get("eventTime")
            try:
                event_time = parse_timestamp_to_utc(raw_time)
            except Exception:
                # Invalid timestamp
                event_time = datetime.fromtimestamp(0, tz=timezone.utc)

            # Extract userIdentity fields safely without fabricating missing values
            u_ident = item.get("userIdentity", {})
            if not isinstance(u_ident, dict):
                u_ident = {}

            principal_id = u_ident.get("principalId")
            arn = u_ident.get("arn")
            account_id = u_ident.get("accountId")
            user_name = u_ident.get("userName")

            req_params = item.get("requestParameters")
            if not isinstance(req_params, dict):
                req_params = {}

            resp_elements = item.get("responseElements")
            if not isinstance(resp_elements, dict):
                resp_elements = None

            resources = item.get("resources", [])
            if not isinstance(resources, list):
                resources = []

            record = CloudTrailRecord(
                event_id=str(event_id),
                event_time=event_time,
                event_source=str(item.get("eventSource", "unknown")),
                event_name=str(item.get("eventName", "unknown")),
                aws_region=str(item.get("awsRegion", "global")),
                source_ip_address=item.get("sourceIPAddress"),
                user_agent=item.get("userAgent"),
                user_identity=u_ident,
                principal_id=principal_id,
                arn=arn,
                account_id=account_id,
                user_name=user_name,
                request_parameters=req_params,
                response_elements=resp_elements,
                resources=resources,
                error_code=item.get("errorCode"),
                error_message=item.get("errorMessage"),
                read_only=item.get("readOnly"),
                file_order_index=idx,
                raw_json=item,
            )
            records.append(record)

        return records

    def parse_file(self, file_path: Union[str, Path]) -> List[CloudTrailRecord]:
        """Parses a CloudTrail JSON file from disk."""
        path = Path(file_path)
        if not path.is_file():
            raise CloudTrailParseError(f"File not found: {file_path}", source_file=str(file_path))

        try:
            content = path.read_text(encoding="utf-8")
        except Exception as e:
            raise CloudTrailParseError(f"Could not read file {file_path}: {e}", source_file=str(file_path))

        return self.parse_string(content, source_name=str(path.name))

    def parse_multiple_files(self, file_paths: List[Union[str, Path]]) -> List[CloudTrailRecord]:
        """Parses and aggregates multiple CloudTrail files, deduplicating records."""
        all_records: List[CloudTrailRecord] = []
        seen_ids = set()

        for fp in file_paths:
            records = self.parse_file(fp)
            for r in records:
                if r.event_id not in seen_ids:
                    seen_ids.add(r.event_id)
                    all_records.append(r)

        return all_records

    def sort_chronologically(self, records: List[CloudTrailRecord]) -> List[CloudTrailRecord]:
        """Sorts normalized records by UTC eventTime while preserving file index as secondary key."""
        return sorted(records, key=lambda r: (r.event_time, r.file_order_index))
