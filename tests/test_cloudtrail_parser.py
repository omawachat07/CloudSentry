"""Tests for CloudTrail JSON parser and normalizer."""
from datetime import datetime, timezone
import pytest
from cloudsentry.core.exceptions import CloudTrailParseError
from cloudsentry.cloudtrail.parser import CloudTrailParser, parse_timestamp_to_utc


def test_parse_single_event():
    parser = CloudTrailParser()
    json_str = """
    {
      "eventID": "ev-001",
      "eventTime": "2026-10-31T12:00:00Z",
      "eventName": "DescribeInstances",
      "eventSource": "ec2.amazonaws.com",
      "awsRegion": "us-east-1"
    }
    """
    records = parser.parse_string(json_str)
    assert len(records) == 1
    r = records[0]
    assert r.event_id == "ev-001"
    assert r.event_name == "DescribeInstances"
    assert r.event_time.tzinfo == timezone.utc


def test_parse_records_array():
    parser = CloudTrailParser()
    json_str = """
    {
      "Records": [
        {
          "eventID": "ev-001",
          "eventTime": "2026-10-31T12:00:00Z",
          "eventName": "ListBuckets"
        },
        {
          "eventID": "ev-002",
          "eventTime": "2026-10-31T12:05:00Z",
          "eventName": "GetBucketLocation"
        }
      ]
    }
    """
    records = parser.parse_string(json_str)
    assert len(records) == 2
    assert records[0].event_name == "ListBuckets"
    assert records[1].event_name == "GetBucketLocation"


def test_malformed_json_error():
    parser = CloudTrailParser()
    bad_json = "{ Records: [ broken json "
    with pytest.raises(CloudTrailParseError) as exc_info:
        parser.parse_string(bad_json, source_name="bad.json")
    assert "Malformed JSON in 'bad.json'" in str(exc_info.value)


def test_missing_optional_fields():
    parser = CloudTrailParser()
    minimal = '{"eventID": "ev-min", "eventName": "TestEvent"}'
    records = parser.parse_string(minimal)
    assert len(records) == 1
    r = records[0]
    assert r.source_ip_address is None
    assert r.user_agent is None
    assert r.user_identity == {}
    assert r.error_code is None


def test_duplicate_event_ids_deduplicated():
    parser = CloudTrailParser()
    json_str = """
    {
      "Records": [
        {"eventID": "dup-1", "eventName": "First"},
        {"eventID": "dup-1", "eventName": "Duplicate"}
      ]
    }
    """
    records = parser.parse_string(json_str)
    assert len(records) == 1
    assert records[0].event_name == "First"


def test_utc_normalization_across_timezones():
    # +05:30 Indian Standard Time
    ts1 = "2026-10-31T17:30:00+05:30"
    utc1 = parse_timestamp_to_utc(ts1)
    assert utc1.hour == 12
    assert utc1.minute == 0
    assert utc1.tzinfo == timezone.utc

    # -04:00 EDT
    ts2 = "2026-10-31T08:00:00-04:00"
    utc2 = parse_timestamp_to_utc(ts2)
    assert utc2.hour == 12
    assert utc2.minute == 0
    assert utc1 == utc2


def test_chronological_sorting_of_out_of_order_events():
    parser = CloudTrailParser()
    events = [
        {"eventID": "ev-3", "eventTime": "2026-10-31T15:00:00Z", "eventName": "Third"},
        {"eventID": "ev-1", "eventTime": "2026-10-31T13:00:00Z", "eventName": "First"},
        {"eventID": "ev-2", "eventTime": "2026-10-31T14:00:00Z", "eventName": "Second"},
    ]
    records = parser.parse_string(str(events).replace("'", '"'))
    sorted_records = parser.sort_chronologically(records)
    assert [r.event_name for r in sorted_records] == ["First", "Second", "Third"]


def test_multiple_files_parsing(tmp_path):
    parser = CloudTrailParser()
    f1 = tmp_path / "part1.json"
    f1.write_text('{"eventID": "e1", "eventName": "Call1"}', encoding="utf-8")
    f2 = tmp_path / "part2.json"
    f2.write_text('{"eventID": "e2", "eventName": "Call2"}', encoding="utf-8")

    combined = parser.parse_multiple_files([f1, f2])
    assert len(combined) == 2
    assert {r.event_id for r in combined} == {"e1", "e2"}
