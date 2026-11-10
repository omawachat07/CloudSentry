"""AWS CloudTrail JSON parser with schema normalization, UTC conversion, and deduplication."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Union

from dateutil import parser as dt_parser

from cloudsentry.core.exceptions import CloudTrailParseError
from cloudsentry.core.models import CloudTrailRecord

MAX_CLOUDTRAIL_BYTES = 50 * 1024 * 1024  # 50 MB safety limit


def parse_timestamp_to_utc(ts_str: Any) -> datetime:
    """Parses arbitrary ISO 8601 timestamp string into timezone-aware UTC datetime.

    Raises ValueError on missing, empty, or unparseable timestamps (never fabricates Unix epoch).
    """
    if isinstance(ts_str, datetime):
        if ts_str.tzinfo is None:
            return ts_str.replace(tzinfo=timezone.utc)
        return ts_str.astimezone(timezone.utc)

    if not isinstance(ts_str, str) or not ts_str.strip():
        raise ValueError("Missing or invalid timestamp string")

    try:
        parsed_dt = dt_parser.parse(ts_str)
    except Exception as e:
        raise ValueError(f"Unparseable timestamp format: '{ts_str}'") from e

    if parsed_dt.tzinfo is None:
        parsed_dt = parsed_dt.replace(tzinfo=timezone.utc)
    else:
        parsed_dt = parsed_dt.astimezone(timezone.utc)
    return parsed_dt


def is_recognizable_cloudtrail_event(item: Any) -> bool:
    """Checks whether a dictionary represents a recognizable CloudTrail audit event.

    A valid event record must be a dict containing a valid non-empty 'eventName' string
    and at least one standard CloudTrail event marker attribute.
    """
    if not isinstance(item, dict):
        return False
    event_name = item.get("eventName")
    if not isinstance(event_name, str) or not event_name.strip():
        return False
    ct_markers = {
        "eventSource",
        "eventVersion",
        "userIdentity",
        "awsRegion",
        "eventTime",
        "eventID",
        "requestParameters",
        "responseElements",
    }
    return any(k in item for k in ct_markers)


class CloudTrailParser:
    """Parser for AWS CloudTrail JSON and JSONL records from strings, files, or collections."""

    def __init__(self) -> None:
        self.last_parse_warnings: List[str] = []
        self.invalid_timestamp_count: int = 0
        self.duplicate_count: int = 0
        self.duplicate_event_ids: List[str] = []

    def parse_string(
        self, content: str, source_name: str = "inline.json"
    ) -> List[CloudTrailRecord]:
        """Parses CloudTrail JSON or JSONL content from a string."""
        self.last_parse_warnings = []
        self.invalid_timestamp_count = 0
        self.duplicate_count = 0
        self.duplicate_event_ids = []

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

        raw_records: List[Any] = []
        if isinstance(data, dict):
            if "Records" in data and isinstance(data["Records"], list):
                raw_records = [
                    item
                    for item in data["Records"]
                    if is_recognizable_cloudtrail_event(item)
                ]
                if not raw_records and data["Records"]:
                    raise CloudTrailParseError(
                        "No valid CloudTrail event records found. Please upload a standard CloudTrail export or supported JSONL event file.",
                        source_file=source_name,
                    )
            elif is_recognizable_cloudtrail_event(data):
                raw_records = [data]
            else:
                raise CloudTrailParseError(
                    "No valid CloudTrail event records found. Please upload a standard CloudTrail export or supported JSONL event file.",
                    source_file=source_name,
                )
        elif isinstance(data, list):
            raw_records = [
                item for item in data if is_recognizable_cloudtrail_event(item)
            ]
            if not raw_records and data:
                raise CloudTrailParseError(
                    "No valid CloudTrail event records found. Please upload a standard CloudTrail export or supported JSONL event file.",
                    source_file=source_name,
                )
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
        self.invalid_timestamp_count = 0
        self.duplicate_count = 0
        self.duplicate_event_ids = []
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
                        valid_sub = [
                            x
                            for x in obj["Records"]
                            if is_recognizable_cloudtrail_event(x)
                        ]
                        raw_items.extend(valid_sub)
                    elif is_recognizable_cloudtrail_event(obj):
                        raw_items.append(obj)
                    else:
                        self.last_parse_warnings.append(
                            f"Line {line_num}: Skipped non-CloudTrail JSON object in '{source_name}'"
                        )
                else:
                    self.last_parse_warnings.append(
                        f"Line {line_num}: Skipped non-object item in '{source_name}'"
                    )
            except json.JSONDecodeError as err:
                self.last_parse_warnings.append(
                    f"Line {line_num}: JSON syntax error ({err.msg}) in '{source_name}'"
                )

        if not raw_items:
            raise CloudTrailParseError(
                "No valid CloudTrail event records found. Please upload a standard CloudTrail export or supported JSONL event file.",
                source_file=source_name,
            )

        return self._normalize_records(raw_items, source_name=source_name)

    def _normalize_records(
        self, raw_records: List[Any], source_name: str = "inline"
    ) -> List[CloudTrailRecord]:
        """Normalizes raw dictionary items into validated CloudTrailRecord models."""

        records: List[CloudTrailRecord] = []
        seen_event_ids: Set[str] = set()

        for idx, item in enumerate(raw_records):
            if not isinstance(item, dict):
                continue

            event_id = str(item.get("eventID") or f"synthetic-id-{idx}")
            if event_id in seen_event_ids:
                self.duplicate_count += 1
                self.duplicate_event_ids.append(event_id)
                self.last_parse_warnings.append(
                    f"Duplicate eventID '{event_id}' detected and skipped."
                )
                continue
            seen_event_ids.add(event_id)

            raw_time = item.get("eventTime")
            event_time_raw = str(raw_time) if raw_time is not None else None
            event_time: Optional[datetime] = None
            timestamp_valid = True
            timestamp_error: Optional[str] = None

            if raw_time is None or (isinstance(raw_time, str) and not raw_time.strip()):
                timestamp_valid = False
                timestamp_error = "Missing eventTime attribute"
                self.invalid_timestamp_count += 1
                self.last_parse_warnings.append(
                    f"Event '{event_id}': Missing eventTime attribute. Timestamp marked unavailable."
                )
            else:
                try:
                    event_time = parse_timestamp_to_utc(raw_time)
                except Exception as e:
                    timestamp_valid = False
                    timestamp_error = f"Invalid eventTime format '{raw_time}': {e}"
                    self.invalid_timestamp_count += 1
                    self.last_parse_warnings.append(
                        f"Event '{event_id}': Invalid eventTime '{raw_time}'. Timestamp marked unavailable."
                    )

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
                event_time_raw=event_time_raw,
                timestamp_valid=timestamp_valid,
                timestamp_error=timestamp_error,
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
        """Sorts normalized records by UTC eventTime while preserving file index as secondary key.

        Records with missing or invalid timestamps are safely sorted to the end.
        """
        return sorted(
            records,
            key=lambda r: (
                0 if r.event_time is not None else 1,
                r.event_time
                if r.event_time is not None
                else datetime.max.replace(tzinfo=timezone.utc),
                r.file_order_index,
            ),
        )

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
            if time_start and (r.event_time is None or r.event_time < time_start):
                continue
            if time_end and (r.event_time is None or r.event_time > time_end):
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
