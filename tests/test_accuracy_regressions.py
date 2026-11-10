"""Accuracy and regression test suite verifying fixes for manual test findings.

Covers:
- Issue 1: Invalid CloudTrail timestamps & timezone offset handling
- Issue 2: CloudTrail JSON schema validation & unsupported file rejection
- Issue 3: S3 public bucket policy detection (CS-CT-S3-001) positive & negative cases
- Issue 4: StopLogging detection (CS-CT-LOG-001) & redundant baseline alert suppression
- Issue 5: Terraform IAM rule ID alignment & catalog registration
- Issue 6: Duplicate event deduplication & timezone normalization
- Issue 7: Honest caller identity attribution on incomplete records
"""

from __future__ import annotations

import json
import urllib.parse
from datetime import timezone
from pathlib import Path

import pytest

from cloudsentry.cloudtrail.normalizer import CloudTrailNormalizer
from cloudsentry.cloudtrail.parser import (
    CloudTrailParser,
    is_recognizable_cloudtrail_event,
    parse_timestamp_to_utc,
)
from cloudsentry.core.exceptions import CloudTrailParseError
from cloudsentry.core.models import (
    AlertType,
    BaselineProfile,
    Confidence,
    Severity,
)
from cloudsentry.detection.engine import DetectionEngine
from cloudsentry.detection.rules.base import DetectionRule
from cloudsentry.detection.rules.baseline_rules import BaselineDeviationRule
from cloudsentry.detection.rules.iam_rules import (
    SuspiciousAccessKeyCreationRule,
)
from cloudsentry.detection.rules.logging_rules import CloudTrailTamperingActivityRule
from cloudsentry.detection.rules.sequence_rules import (
    PrivilegeEscalationThenPersistenceSequenceRule,
)
from cloudsentry.detection.rules.storage_rules import S3PublicExposureActivityRule
from cloudsentry.rules_catalog import RuleCatalog
from cloudsentry.terraform.engine import TerraformEngine

# =============================================================================
# ISSUE 1: INVALID CLOUDTRAIL TIMESTAMPS
# =============================================================================


def test_issue1_invalid_timestamp_string_never_converts_to_epoch() -> None:
    """An unparseable timestamp must NOT normalize to 1970-01-01 00:00:00."""
    parser = CloudTrailParser()
    raw_json = json.dumps(
        {
            "eventID": "ts-err-01",
            "eventName": "DescribeInstances",
            "eventSource": "ec2.amazonaws.com",
            "eventTime": "not-a-timestamp",
            "awsRegion": "us-east-1",
        }
    )
    records = parser.parse_string(raw_json)
    assert len(records) == 1
    r = records[0]

    assert r.event_time is None
    assert r.timestamp_valid is False
    assert r.event_time_raw == "not-a-timestamp"
    assert r.timestamp_error is not None
    assert "Invalid eventTime" in r.timestamp_error
    assert parser.invalid_timestamp_count == 1
    assert any("Timestamp marked unavailable" in w for w in parser.last_parse_warnings)


def test_issue1_missing_timestamp_attribute() -> None:
    """Missing eventTime attribute is flagged as unavailable rather than defaulting to epoch."""
    parser = CloudTrailParser()
    raw_json = json.dumps(
        {
            "eventID": "ts-missing-02",
            "eventName": "ListBuckets",
            "eventSource": "s3.amazonaws.com",
            "awsRegion": "us-east-1",
        }
    )
    records = parser.parse_string(raw_json)
    assert len(records) == 1
    r = records[0]

    assert r.event_time is None
    assert r.timestamp_valid is False
    assert r.event_time_raw is None
    assert parser.invalid_timestamp_count == 1
    assert any("Missing eventTime attribute" in w for w in parser.last_parse_warnings)


def test_issue1_parse_timestamp_to_utc_exceptions() -> None:
    """Direct parse_timestamp_to_utc raises ValueError on bad or missing values."""
    with pytest.raises(ValueError, match="Missing or invalid timestamp string"):
        parse_timestamp_to_utc("")

    with pytest.raises(ValueError, match="Missing or invalid timestamp string"):
        parse_timestamp_to_utc(None)

    with pytest.raises(ValueError, match="Unparseable timestamp format"):
        parse_timestamp_to_utc("invalid-iso-date-string")


def test_issue1_valid_utc_and_offsets() -> None:
    """UTC, positive offset (IST +05:30), and negative offset (EDT -04:00) normalize to UTC."""
    # Standard UTC
    dt_utc = parse_timestamp_to_utc("2026-10-31T14:30:00Z")
    assert dt_utc.tzinfo == timezone.utc
    assert dt_utc.hour == 14
    assert dt_utc.minute == 30

    # +05:30 IST -> 20:00:00 IST is 14:30:00 UTC
    dt_ist = parse_timestamp_to_utc("2026-10-31T20:00:00+05:30")
    assert dt_ist.tzinfo == timezone.utc
    assert dt_ist.hour == 14
    assert dt_ist.minute == 30

    # -04:00 EDT -> 10:30:00 EDT is 14:30:00 UTC
    dt_edt = parse_timestamp_to_utc("2026-10-31T10:30:00-04:00")
    assert dt_edt.tzinfo == timezone.utc
    assert dt_edt.hour == 14
    assert dt_edt.minute == 30
    assert dt_utc == dt_ist == dt_edt


def test_issue1_invalid_timestamp_excluded_from_sequence_correlation() -> None:
    """Events with invalid timestamps must not participate in time-window sequence correlation."""
    parser = CloudTrailParser()
    events = [
        {
            "eventID": "seq-elev-01",
            "eventTime": "not-a-valid-timestamp",  # Invalid timestamp
            "eventName": "AttachUserPolicy",
            "eventSource": "iam.amazonaws.com",
            "requestParameters": {
                "userName": "bad-actor",
                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
            },
        },
        {
            "eventID": "seq-key-02",
            "eventTime": "2026-10-31T14:10:00Z",
            "eventName": "CreateAccessKey",
            "eventSource": "iam.amazonaws.com",
            "requestParameters": {"userName": "bad-actor"},
        },
    ]
    records = parser.parse_string(json.dumps(events))
    assert len(records) == 2
    assert records[0].timestamp_valid is False

    seq_rule = PrivilegeEscalationThenPersistenceSequenceRule(time_window_minutes=60)
    alerts = seq_rule.evaluate(records)
    # Must NOT correlate because elevation event has no valid timestamp to compute time_window
    assert len(alerts) == 0


# =============================================================================
# ISSUE 2: CLOUDTRAIL JSON SCHEMA VALIDATION
# =============================================================================


def test_issue2_reject_expected_checks_metadata_file() -> None:
    """Rejects docs/metadata/expected_checks.json with the required explicit error message."""
    metadata_path = (
        Path(__file__).resolve().parent.parent
        / "docs"
        / "metadata"
        / "expected_checks.json"
    )
    content = metadata_path.read_text(encoding="utf-8")

    parser = CloudTrailParser()
    with pytest.raises(CloudTrailParseError) as exc_info:
        parser.parse_string(content, source_name="expected_checks.json")

    assert (
        "No valid CloudTrail event records found. Please upload a standard CloudTrail export or supported JSONL event file."
        in str(exc_info.value)
    )


def test_issue2_reject_generic_json_object() -> None:
    """Generic JSON objects without CloudTrail event markers must be cleanly rejected."""
    parser = CloudTrailParser()
    bad_obj = json.dumps({"status": "healthy", "uptime_seconds": 3600, "workers": 4})

    with pytest.raises(CloudTrailParseError) as exc_info:
        parser.parse_string(bad_obj, source_name="healthcheck.json")

    assert (
        "No valid CloudTrail event records found. Please upload a standard CloudTrail export or supported JSONL event file."
        in str(exc_info.value)
    )


def test_issue2_reject_generic_json_array() -> None:
    """Generic JSON arrays lacking CloudTrail event markers must be rejected."""
    parser = CloudTrailParser()
    bad_arr = json.dumps(
        [{"id": 1, "name": "Item Alpha"}, {"id": 2, "name": "Item Beta"}]
    )

    with pytest.raises(CloudTrailParseError) as exc_info:
        parser.parse_string(bad_arr, source_name="items.json")

    assert (
        "No valid CloudTrail event records found. Please upload a standard CloudTrail export or supported JSONL event file."
        in str(exc_info.value)
    )


def test_issue2_reject_generic_jsonl() -> None:
    """Line-delimited JSON with non-CloudTrail data must be rejected."""
    parser = CloudTrailParser()
    bad_jsonl = '{"msg": "User login ok"}\n{"msg": "User logout ok"}\n'

    with pytest.raises(CloudTrailParseError) as exc_info:
        parser.parse_jsonl_string(bad_jsonl, source_name="system_logs.jsonl")

    assert (
        "No valid CloudTrail event records found. Please upload a standard CloudTrail export or supported JSONL event file."
        in str(exc_info.value)
    )


def test_issue2_accept_valid_cloudtrail_event() -> None:
    """Valid CloudTrail events are recognized and accepted."""
    assert (
        is_recognizable_cloudtrail_event(
            {"eventName": "DescribeInstances", "eventSource": "ec2.amazonaws.com"}
        )
        is True
    )
    assert (
        is_recognizable_cloudtrail_event(
            {"eventName": "ListBuckets", "eventVersion": "1.08"}
        )
        is True
    )
    assert is_recognizable_cloudtrail_event({"status": "ok"}) is False
    assert is_recognizable_cloudtrail_event("not a dict") is False


# =============================================================================
# ISSUE 3: S3 PUBLIC BUCKET POLICY DETECTION (CS-CT-S3-001)
# =============================================================================


def test_issue3_s3_public_exposure_dict_policy() -> None:
    """CS-CT-S3-001 detects public bucket policy when bucketPolicy is provided as a dict."""
    parser = CloudTrailParser()
    payload = {
        "eventID": "s3-test-01",
        "eventTime": "2026-10-31T14:00:00Z",
        "eventName": "PutBucketPolicy",
        "eventSource": "s3.amazonaws.com",
        "userIdentity": {"type": "IAMUser", "userName": "admin-user"},
        "requestParameters": {
            "bucketName": "target-public-bucket",
            "bucketPolicy": {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}
                ],
            },
        },
    }
    records = parser.parse_string(json.dumps(payload))
    rule = S3PublicExposureActivityRule()
    alerts = rule.evaluate(records)

    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule_id == "CS-CT-S3-001"
    assert a.severity == Severity.CRITICAL
    assert a.alert_type == AlertType.CONFIRMED_EXPOSURE
    assert a.supporting_event_ids == ["s3-test-01"]
    assert "target-public-bucket" in a.affected_resources


def test_issue3_s3_public_exposure_json_string_and_aws_wildcard() -> None:
    """CS-CT-S3-001 detects public policy formatted as JSON string with {'AWS': '*'."""
    parser = CloudTrailParser()
    policy_str = json.dumps(
        {
            "Statement": [
                {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "s3:*"}
            ]
        }
    )
    payload = {
        "eventID": "s3-test-02",
        "eventTime": "2026-10-31T14:00:00Z",
        "eventName": "PutBucketPolicy",
        "eventSource": "s3.amazonaws.com",
        "requestParameters": {
            "bucketName": "corp-data",
            "policy": policy_str,
        },
    }
    records = parser.parse_string(json.dumps(payload))
    rule = S3PublicExposureActivityRule()
    alerts = rule.evaluate(records)

    assert len(alerts) == 1
    assert alerts[0].rule_id == "CS-CT-S3-001"


def test_issue3_s3_public_exposure_url_encoded_policy() -> None:
    """CS-CT-S3-001 detects URL-encoded JSON policy string with {'AWS': ['*']}."""
    parser = CloudTrailParser()
    inner_policy = json.dumps(
        {
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": ["*"]},
                    "Action": "s3:GetObject",
                }
            ]
        }
    )
    url_encoded = urllib.parse.quote(inner_policy)
    payload = {
        "eventID": "s3-test-03",
        "eventTime": "2026-10-31T14:00:00Z",
        "eventName": "PutBucketPolicy",
        "eventSource": "s3.amazonaws.com",
        "requestParameters": {
            "bucketName": "url-bucket",
            "Policy": url_encoded,
        },
    }
    records = parser.parse_string(json.dumps(payload))
    rule = S3PublicExposureActivityRule()
    alerts = rule.evaluate(records)

    assert len(alerts) == 1
    assert alerts[0].rule_id == "CS-CT-S3-001"


def test_issue3_s3_private_policy_negative() -> None:
    """CS-CT-S3-001 must NOT trigger on private bucket policies with specific IAM principal."""
    parser = CloudTrailParser()
    payload = {
        "eventID": "s3-priv-01",
        "eventTime": "2026-10-31T14:00:00Z",
        "eventName": "PutBucketPolicy",
        "eventSource": "s3.amazonaws.com",
        "requestParameters": {
            "bucketName": "strictly-internal-bucket",
            "bucketPolicy": {
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                        "Action": "s3:*",
                    }
                ]
            },
        },
    }
    records = parser.parse_string(json.dumps(payload))
    rule = S3PublicExposureActivityRule()
    alerts = rule.evaluate(records)
    assert len(alerts) == 0


def test_issue3_s3_deny_effect_negative() -> None:
    """CS-CT-S3-001 must NOT trigger when Effect is 'Deny', even if Principal is '*'."""
    parser = CloudTrailParser()
    payload = {
        "eventID": "s3-deny-01",
        "eventTime": "2026-10-31T14:00:00Z",
        "eventName": "PutBucketPolicy",
        "eventSource": "s3.amazonaws.com",
        "requestParameters": {
            "bucketName": "deny-bucket",
            "bucketPolicy": {
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Principal": "*",
                        "Action": "s3:PutObject",
                    }
                ]
            },
        },
    }
    records = parser.parse_string(json.dumps(payload))
    rule = S3PublicExposureActivityRule()
    alerts = rule.evaluate(records)
    assert len(alerts) == 0


def test_issue3_s3_missing_or_malformed_policy_negative() -> None:
    """CS-CT-S3-001 does NOT trigger solely because PutBucketPolicy was called with missing/corrupt policy."""
    parser = CloudTrailParser()
    payload = {
        "eventID": "s3-malformed-01",
        "eventTime": "2026-10-31T14:00:00Z",
        "eventName": "PutBucketPolicy",
        "eventSource": "s3.amazonaws.com",
        "requestParameters": {
            "bucketName": "corrupted-bucket",
            "bucketPolicy": "{ not valid json policy ",
        },
    }
    records = parser.parse_string(json.dumps(payload))
    rule = S3PublicExposureActivityRule()
    alerts = rule.evaluate(records)
    assert len(alerts) == 0


# =============================================================================
# ISSUE 4: STOPLOGGING DETECTION & DEDUPLICATION
# =============================================================================


def test_issue4_stoplogging_triggers_independently_in_engine() -> None:
    """StopLogging event triggers CS-CT-LOG-001 in default DetectionEngine without baseline."""
    parser = CloudTrailParser()
    event = {
        "eventID": "log-tamper-01",
        "eventTime": "2026-10-31T14:55:00Z",
        "eventName": "StopLogging",
        "eventSource": "cloudtrail.amazonaws.com",
        "awsRegion": "us-east-1",
        "userIdentity": {"type": "IAMUser", "userName": "intruder-analyst"},
        "requestParameters": {"name": "main-audit-trail"},
    }
    records = parser.parse_string(json.dumps(event))
    engine = DetectionEngine()
    alerts = engine.analyze(records)

    assert any(a.rule_id == "CS-CT-LOG-001" for a in alerts)
    log_alert = next(a for a in alerts if a.rule_id == "CS-CT-LOG-001")
    assert log_alert.severity == Severity.CRITICAL
    assert log_alert.supporting_event_ids == ["log-tamper-01"]


def test_issue4_suppress_redundant_generic_baseline_alert() -> None:
    """When CS-CT-LOG-001 triggers on StopLogging, redundant generic CS-CT-BASE-001 is suppressed."""
    parser = CloudTrailParser()
    event = {
        "eventID": "log-tamper-02",
        "eventTime": "2026-10-31T14:55:00Z",
        "eventName": "StopLogging",
        "eventSource": "cloudtrail.amazonaws.com",
        "awsRegion": "us-east-1",  # In approved regions
        "userIdentity": {"type": "IAMUser", "userName": "authorized-operator"},
        "requestParameters": {"name": "corp-audit-trail"},
    }
    records = parser.parse_string(json.dumps(event))

    # Baseline with no principal restriction; sensitive action causes baseline rule to trigger
    baseline = BaselineProfile(
        allowed_regions=["us-east-1"],
        allowed_principals=[],  # No principal restriction
        sensitive_unapproved_actions=["StopLogging"],
    )
    rules: list[DetectionRule] = [
        CloudTrailTamperingActivityRule(),
        BaselineDeviationRule(baseline),
    ]
    engine = DetectionEngine(rules=rules)
    alerts = engine.analyze(records)

    # Exactly 1 alert: CS-CT-LOG-001, and redundant CS-CT-BASE-001 is suppressed
    assert len(alerts) == 1
    assert alerts[0].rule_id == "CS-CT-LOG-001"


def test_issue4_preserve_baseline_alert_when_genuine_deviation_exists() -> None:
    """When StopLogging occurs with region/principal deviation, CS-CT-BASE-001 is NOT suppressed."""
    parser = CloudTrailParser()
    event = {
        "eventID": "log-tamper-03",
        "eventTime": "2026-10-31T14:55:00Z",
        "eventName": "StopLogging",
        "eventSource": "cloudtrail.amazonaws.com",
        "awsRegion": "eu-central-1",  # Unapproved region
        "userIdentity": {"type": "IAMUser", "userName": "unapproved-user"},
        "requestParameters": {"name": "corp-audit-trail"},
    }
    records = parser.parse_string(json.dumps(event))

    baseline = BaselineProfile(
        allowed_regions=["us-east-1"],
        allowed_principals=["admin-auditor"],  # unapproved-user is not approved
        sensitive_unapproved_actions=["StopLogging"],
    )
    rules: list[DetectionRule] = [
        CloudTrailTamperingActivityRule(),
        BaselineDeviationRule(baseline),
    ]
    engine = DetectionEngine(rules=rules)
    alerts = engine.analyze(records)

    # Both alerts are retained: dedicated CS-CT-LOG-001 AND baseline deviation
    rule_ids = {a.rule_id for a in alerts}
    assert "CS-CT-LOG-001" in rule_ids
    assert "CS-CT-BASE-001" in rule_ids


# =============================================================================
# ISSUE 5: TERRAFORM IAM RULE ID ALIGNMENT & CATALOG INTEGRITY
# =============================================================================


def test_issue5_terraform_iam_rule_id_alignment() -> None:
    """Verify all 5 IAM rule IDs and descriptions in RuleCatalog."""
    catalog = RuleCatalog()

    r1 = catalog.get_rule("CS-TF-IAM-001")
    assert r1 is not None
    assert r1.rule_name == "IAM Policy Uses Wildcard Action"
    assert r1.severity == "HIGH"

    r2 = catalog.get_rule("CS-TF-IAM-002")
    assert r2 is not None
    assert r2.rule_name == "IAM Policy Uses Wildcard Resource"
    assert r2.severity == "HIGH"

    r3 = catalog.get_rule("CS-TF-IAM-003")
    assert r3 is not None
    assert r3.rule_name == "IAM Policy Grants Full Administrator Privileges"
    assert r3.severity == "CRITICAL"

    r4 = catalog.get_rule("CS-TF-IAM-004")
    assert r4 is not None
    assert (
        r4.rule_name == "IAM Policy Grants Potential Privilege Escalation Permissions"
    )
    assert r4.severity == "HIGH"

    r5 = catalog.get_rule("CS-TF-IAM-005")
    assert r5 is not None
    assert r5.rule_name == "IAM Role Trust Policy Allows Unrestricted Assumption (*)"
    assert r5.severity == "CRITICAL"


def test_issue5_every_generated_finding_matches_rule_catalog() -> None:
    """Every finding produced by TerraformEngine matches an exact entry in RuleCatalog."""
    engine = TerraformEngine()
    catalog = RuleCatalog()
    catalog_rule_ids = {r.rule_id for r in catalog.get_all_rules()}

    # Sample HCL triggering multiple rule types
    hcl = """
    resource "aws_iam_policy" "wildcard_action_only" {
      name = "WildcardActionPolicy"
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [
          {
            Effect = "Allow"
            Action = "s3:*"
            Resource = "arn:aws:s3:::internal-bucket"
          }
        ]
      })
    }

    resource "aws_iam_policy" "full_admin" {
      name = "FullAdminPolicy"
      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [
          {
            Effect = "Allow"
            Action = "*"
            Resource = "*"
          }
        ]
      })
    }

    resource "aws_security_group" "ssh_ingress" {
      name = "ssh-sg"
      ingress {
        from_port = 22
        to_port = 22
        protocol = "tcp"
        cidr_blocks = ["0.0.0.0/0"]
      }
    }
    """
    findings = engine.analyze_content(hcl)
    assert len(findings) >= 3

    for f in findings:
        assert f.rule_id in catalog_rule_ids
        catalog_entry = catalog.get_rule(f.rule_id)
        assert catalog_entry is not None
        assert f.rule_name == catalog_entry.rule_name
        assert f.severity.value == catalog_entry.severity


# =============================================================================
# ISSUE 6: DUPLICATE EVENT TEST DATA FIXTURE
# =============================================================================


def test_issue6_duplicate_events_fixture() -> None:
    """Tests samples/manual/operation_exposed_cloud/duplicate_events.jsonl fixture."""
    fixture_path = (
        Path(__file__).resolve().parent.parent
        / "samples"
        / "manual"
        / "operation_exposed_cloud"
        / "duplicate_events.jsonl"
    )
    assert fixture_path.exists()

    parser = CloudTrailParser()
    content = fixture_path.read_text(encoding="utf-8")
    records = parser.parse_jsonl_string(content, source_name="duplicate_events.jsonl")

    # Fixture contains 4 lines: 2 duplicates (cs-dup-001), 1 unique (cs-unique-002), 1 offset (cs-tz-003)
    assert parser.duplicate_count == 1
    assert "cs-dup-001" in parser.duplicate_event_ids
    assert len(records) == 3

    # Timezone normalization check: cs-tz-003 with 19:45:00+05:30 -> 14:15:00Z UTC
    tz_record = next(r for r in records if r.event_id == "cs-tz-003")
    assert tz_record.event_time is not None
    assert tz_record.event_time.tzinfo == timezone.utc
    assert tz_record.event_time.hour == 14
    assert tz_record.event_time.minute == 15

    # Zero duplicate alerts
    engine = DetectionEngine()
    alerts = engine.analyze(records)
    # The fixture contains benign DescribeInstances, ListBuckets, GetCallerIdentity
    assert len(alerts) == 0


# =============================================================================
# ISSUE 7: PRINCIPAL ATTRIBUTION ON INCOMPLETE RECORDS
# =============================================================================


def test_issue7_incomplete_caller_identity_normalizes_to_unavailable() -> None:
    """Incomplete userIdentity returns 'Unavailable', never fabricated 'Unknown:IAMUser'."""
    parser = CloudTrailParser()
    payload = {
        "eventID": "attr-01",
        "eventTime": "2026-10-31T14:00:00Z",
        "eventName": "CreateAccessKey",
        "eventSource": "iam.amazonaws.com",
        "userIdentity": {
            "type": "IAMUser",
            # No userName, arn, or principalId
        },
        "requestParameters": {"userName": "target-service-user"},
    }
    records = parser.parse_string(json.dumps(payload))
    assert len(records) == 1
    r = records[0]

    assert CloudTrailNormalizer.get_effective_principal(r) == "Unavailable"
    assert CloudTrailNormalizer.has_known_principal(r) is False
    assert CloudTrailNormalizer.get_identity_type(r) == "IAMUser"

    rule = SuspiciousAccessKeyCreationRule()
    alerts = rule.evaluate(records)
    assert len(alerts) == 1
    a = alerts[0]

    # Attribution must be honest:
    assert "Unknown:IAMUser" not in a.explanation
    assert "Unavailable" in a.explanation or "Identity Type: 'IAMUser'" in a.explanation
    assert a.confidence == Confidence.MEDIUM
    assert "lacks userName, ARN, and principalId" in a.limitations


def test_issue7_honest_attribution_across_s3_rules() -> None:
    """S3 rules downgrade confidence to MEDIUM and explain missing evidence when principal is unavailable."""
    parser = CloudTrailParser()
    payload = {
        "eventID": "attr-s3-02",
        "eventTime": "2026-10-31T14:00:00Z",
        "eventName": "PutBucketPolicy",
        "eventSource": "s3.amazonaws.com",
        "userIdentity": {"type": "AssumedRole"},  # Incomplete
        "requestParameters": {
            "bucketName": "anon-bucket",
            "bucketPolicy": {
                "Statement": [
                    {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}
                ]
            },
        },
    }
    records = parser.parse_string(json.dumps(payload))
    rule = S3PublicExposureActivityRule()
    alerts = rule.evaluate(records)

    assert len(alerts) == 1
    a = alerts[0]
    assert "Unknown:AssumedRole" not in a.explanation
    assert "Unavailable" in a.explanation
    assert a.confidence == Confidence.MEDIUM
    assert "lacks userName, ARN, and principalId" in a.limitations


def test_issue7_honest_attribution_across_tampering_rule() -> None:
    """Tampering rule downgrades confidence to MEDIUM when principal is unavailable."""
    parser = CloudTrailParser()
    payload = {
        "eventID": "attr-log-03",
        "eventTime": "2026-10-31T14:00:00Z",
        "eventName": "StopLogging",
        "eventSource": "cloudtrail.amazonaws.com",
        "userIdentity": {},  # Completely empty
        "requestParameters": {"name": "audit-trail"},
    }
    records = parser.parse_string(json.dumps(payload))
    rule = CloudTrailTamperingActivityRule()
    alerts = rule.evaluate(records)

    assert len(alerts) == 1
    a = alerts[0]
    assert a.confidence == Confidence.MEDIUM
    assert "Unavailable" in a.explanation
    assert "lacks userName, ARN, and principalId" in a.limitations


# =============================================================================
# ADDITIONAL FINAL MANUAL VALIDATION REGRESSIONS
# =============================================================================


def test_final_validation_invalid_timestamp_display_string() -> None:
    """Invalid timestamps format as 'Timestamp unavailable', never 00:00:00 or 1970."""
    parser = CloudTrailParser()
    payload = {
        "eventID": "display-ts-01",
        "eventTime": "not-a-timestamp",
        "eventName": "DescribeInstances",
        "eventSource": "ec2.amazonaws.com",
    }
    records = parser.parse_string(json.dumps(payload))
    r = records[0]
    assert r.timestamp_valid is False
    assert r.event_time is None

    # Simulate display formatting
    display_str = (
        r.event_time.strftime("%Y-%m-%d %H:%M:%S")
        if (r.timestamp_valid and r.event_time is not None)
        else "Timestamp unavailable"
    )
    assert display_str == "Timestamp unavailable"
    assert "1970" not in display_str
    assert "00:00:00" not in display_str


def test_final_validation_preserve_single_event_detection_with_invalid_timestamp() -> (
    None
):
    """Preserves valid single-event detections when timestamp is invalid, disclosing limitation."""
    parser = CloudTrailParser()
    payload = {
        "eventID": "s3-no-time-01",
        "eventTime": "invalid-time",
        "eventName": "PutBucketPolicy",
        "eventSource": "s3.amazonaws.com",
        "userIdentity": {"type": "IAMUser", "userName": "developer"},
        "requestParameters": {
            "bucketName": "exposed-bucket",
            "bucketPolicy": {
                "Statement": [
                    {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}
                ]
            },
        },
    }
    records = parser.parse_string(json.dumps(payload))
    assert len(records) == 1
    assert records[0].timestamp_valid is False

    rule = S3PublicExposureActivityRule()
    alerts = rule.evaluate(records)

    # Single-event detection triggers because policy is confirmed public
    assert len(alerts) == 1
    a = alerts[0]
    assert a.rule_id == "CS-CT-S3-001"
    assert a.severity == Severity.CRITICAL
    # Limitation must clearly disclose timestamp unavailability
    assert "Event timestamp is unavailable/invalid" in a.limitations
    assert "excluded from time-based sequence correlation" in a.limitations


def test_final_validation_cs_tf_iam_002_readonly_actions_on_wildcard_resource_negative() -> (
    None
):
    """CS-TF-IAM-002 must NOT trigger on read-only actions (Describe/Get/List) with service prefix against Resource '*'."""
    hcl = """
    resource "aws_iam_policy" "read_only_inventory" {
      name        = "ReadOnlyInventoryPolicy"
      description = "Read-only inventory access across account"

      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [
          {
            Effect = "Allow"
            Action = [
              "ec2:DescribeInstances",
              "ec2:DescribeSecurityGroups",
              "s3:ListAllMyBuckets",
              "s3:GetObject"
            ]
            Resource = "*"
          }
        ]
      })
    }
    """
    engine = TerraformEngine()
    findings = engine.analyze_content(hcl, source_file="main.tf")

    # Read-only actions against Resource '*' must NOT be flagged as wildcard resource write access
    iam_002_findings = [f for f in findings if f.rule_id == "CS-TF-IAM-002"]
    assert len(iam_002_findings) == 0


def test_final_validation_cs_tf_iam_002_write_actions_on_wildcard_resource_positive() -> (
    None
):
    """CS-TF-IAM-002 triggers when write/modification actions target Resource '*'."""
    hcl = """
    resource "aws_iam_policy" "broad_write_policy" {
      name        = "BroadWritePolicy"
      description = "Write access to all resources"

      policy = jsonencode({
        Version = "2012-10-17"
        Statement = [
          {
            Effect = "Allow"
            Action = [
              "s3:PutObject",
              "ec2:RunInstances"
            ]
            Resource = "*"
          }
        ]
      })
    }
    """
    engine = TerraformEngine()
    findings = engine.analyze_content(hcl, source_file="main.tf")

    iam_002_findings = [f for f in findings if f.rule_id == "CS-TF-IAM-002"]
    assert len(iam_002_findings) == 1
    f = iam_002_findings[0]
    assert f.rule_id == "CS-TF-IAM-002"
    assert f.severity == Severity.HIGH
    assert "s3:PutObject" in f.evidence_text or "s3:PutObject" in f.evidence.get(
        "actions", []
    )
