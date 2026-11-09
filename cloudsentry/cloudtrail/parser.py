"""AWS CloudTrail JSON parser with schema normalization, UTC conversion, and deduplication."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Union, cast

from dateutil import parser as dt_parser  # type: ignore[import-untyped]

from cloudsentry.core.exceptions import CloudTrailParseError
from cloudsentry.core.models import CloudTrailRecord


MAX_CLOUDTRAIL_BYTES = 50 * 1024 * 1024  # 50 MB safety limit


def parse_timestamp_to_utc(ts_str: Any) -> datetime:
    """Parses arbitrary ISO 8601 timestamp string into timezone-aware UTC datetime."""
    if isinstance(ts_str, datetime):
        if ts_str.tzinfo is None:
            return ts_str.replace(tzinfo=timezone.utc)
        return ts_str.astimezone(timezone.utc)

    if not isinstance(ts_str, str) or not ts_str.strip():
        # Fallback to UTC epoch if missing, never fabricate arbitrary dates
        raise ValueError("Missing or invalid timestamp string")

    parsed_obj = dt_parser.parse(ts_str)
    parsed_dt: datetime = cast(datetime, parsed_obj)
    if parsed_dt.tzinfo is None:
        parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
    else:
        parsed_dt = parsed_dt.astimezone(timezone.utc)
    return parsed_dt


class CloudTrailParser:
    """Parser for AWS CloudTrail JSON and JSONL records from strings, files, or collections."""

    def __init__(self) -> None:
        self.last_parse_warnings: List[str] = []

    def parse_string(
        self, content: str, source_name: str = "inline.json"
    ) -> List[CloudTrailRecord]:
        """Parses CloudTrail JSON or JSONL content from a string."""
        self.last_parse_warnings = []
        if not content or not content.strip():
            return []

        if len(content.encode("utf-8")) > MAX_CLOUDTRAIL_BYTES:
            raise CloudTrailParseError(
                f"Content size exceeds maximum limit of {MAX_CLOUDTRAIL_BYTES} bytes.",
                source_file=source_name,
            )

        if source_name.endswith(".jsonl"):
            return self.parse_jsonl_string(content, source_name=source_name)

        try:
            data = json.loads(content)
        except json.JSONDecodeError as e:
            # If not explicitly named .json and looks like jsonl, try jsonl fallback
            if "\n" in content.strip() and not source_name.endswith(".json"):
                try:
                    return self.parse_jsonl_string(content, source_name=source_name)
                except Exception:
                    pass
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

        return self._normalize_records(raw_records, source_name=source_name)

    def parse_jsonl_string(
        self, content: str, source_name: str = "inline.jsonl"
    ) -> List[CloudTrailRecord]:
        """Parses JSON Lines (.jsonl) content, recovering from isolated invalid records."""
        self.last_parse_warnings = []
        raw_items: List[Dict[str, Any]] = []
        lines = content.splitlines()

        for line_num, line in enumerate(lines, 1):
            stripped = line.strip()
            if not stripped:
                continue
            try:
                obj = json.loads(stripped)
                if isinstance(obj, dict):
                    if "Records" in obj and isinstance(obj["Records"], list):
                        raw_items.extend(obj["Records"])
                    else:
                        raw_items.append(obj)
                else:
                    self.last_parse_warnings.append(
                        f"Line {line_num}: Skipped non-object item in '{source_name}'"
                    )
            except json.JSONDecodeError as err:
                self.last_parse_warnings.append(
                    f"Line {line_num}: JSON syntax error ({err.msg}) in '{source_name}'"
                )

        if not raw_items and self.last_parse_warnings:
            raise CloudTrailParseError(
                f"No valid CloudTrail records could be parsed from '{source_name}'. Errors: {'; '.join(self.last_parse_warnings[:3])}",
                source_file=source_name,
            )

        return self._normalize_records(raw_items, source_name=source_name)

    def _normalize_records(
        self, raw_records: List[Any], source_name: str = "inline"
    ) -> List[CloudTrailRecord]:
        """Normalizes raw dictionary items into validated CloudTrailRecord models."""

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
            raise CloudTrailParseError(
                f"File not found: {file_path}", source_file=str(file_path)
            )

        try:
            content = path.read_text(encoding="utf-8")
        except Exception as e:
            raise CloudTrailParseError(
                f"Could not read file {file_path}: {e}", source_file=str(file_path)
            )

        return self.parse_string(content, source_name=str(path.name))

    def parse_multiple_files(
        self, file_paths: List[Union[str, Path]]
    ) -> List[CloudTrailRecord]:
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

    def sort_chronologically(
        self, records: List[CloudTrailRecord]
    ) -> List[CloudTrailRecord]:
        """Sorts normalized records by UTC eventTime while preserving file index as secondary key."""
        return sorted(records, key=lambda r: (r.event_time, r.file_order_index))

    @staticmethod
    def filter_records(
        records: List[CloudTrailRecord],
        time_start: Optional[datetime] = None,
        time_end: Optional[datetime] = None,
        event_name: Optional[str] = None,
        event_source: Optional[str] = None,
        principal: Optional[str] = None,
        region: Optional[str] = None,
        source_ip: Optional[str] = None,
        resource_keyword: Optional[str] = None,
        event_id: Optional[str] = None,
        errors_only: bool = False,
    ) -> List[CloudTrailRecord]:
        """Filters normalized CloudTrail records based on analyst criteria."""
        filtered = []
        p_lower = principal.strip().lower() if principal else None
        en_lower = event_name.strip().lower() if event_name else None
        es_lower = event_source.strip().lower() if event_source else None
        reg_lower = region.strip().lower() if region else None
        ip_strip = source_ip.strip() if source_ip else None
        res_lower = resource_keyword.strip().lower() if resource_keyword else None
        eid_strip = event_id.strip() if event_id else None

        for r in records:
            if time_start and r.event_time < time_start:
                continue
            if time_end and r.event_time > time_end:
                continue
            if errors_only and not r.error_code:
                continue
            if eid_strip and eid_strip.lower() not in r.event_id.lower():
                continue
            if en_lower and en_lower not in r.event_name.lower():
                continue
            if es_lower and es_lower not in r.event_source.lower():
                continue
            if reg_lower and reg_lower != r.aws_region.lower():
                continue
            if ip_strip and (
                not r.source_ip_address or ip_strip not in r.source_ip_address
            ):
                continue
            if p_lower:
                caller_ident = (
                    f"{r.user_name or ''} {r.principal_id or ''} {r.arn or ''}".lower()
                )
                if p_lower not in caller_ident:
                    continue
            if res_lower:
                res_match = False
                for item in r.resources:
                    if isinstance(item, dict):
                        for v in item.values():
                            if isinstance(v, str) and res_lower in v.lower():
                                res_match = True
                                break
                    if res_match:
                        break
                if not res_match:
                    continue

            filtered.append(r)
        return filtered
