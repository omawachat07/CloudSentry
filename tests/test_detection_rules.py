"""Tests for CloudTrail detection engine and security rules."""
from datetime import datetime, timezone
from cloudsentry.core.models import AlertType, BaselineProfile, Severity
from cloudsentry.cloudtrail.parser import CloudTrailParser
from cloudsentry.detection.engine import DetectionEngine
from cloudsentry.detection.rules.sequence_rules import PrivilegeEscalationThenPersistenceSequenceRule
from cloudsentry.detection.rules.baseline_rules import BaselineDeviationRule


def test_s3_public_bucket_policy_detection():
    parser = CloudTrailParser()
    json_str = """
    {
      "eventID": "s3-ev-1",
      "eventTime": "2026-10-31T12:00:00Z",
      "eventName": "PutBucketPolicy",
      "requestParameters": {
        "bucketName": "target-bucket",
        "bucketPolicy": {
          "Statement": [
            {
              "Effect": "Allow",
              "Principal": "*",
              "Action": "s3:GetObject"
            }
          ]
        }
      }
    }
    """
    records = parser.parse_string(json_str)
    engine = DetectionEngine()
    alerts = engine.analyze(records)
    assert any(a.rule_id == "CS-CT-S3-001" for a in alerts)
    f = next(a for a in alerts if a.rule_id == "CS-CT-S3-001")
    assert f.severity == Severity.CRITICAL
    assert f.alert_type == AlertType.CONFIRMED_EXPOSURE


def test_benign_activity_no_alert():
    parser = CloudTrailParser()
    json_str = """
    {
      "eventID": "benign-1",
      "eventTime": "2026-10-31T12:00:00Z",
      "eventName": "DescribeInstances",
      "awsRegion": "us-east-1",
      "userIdentity": {"type": "IAMUser", "userName": "developer"}
    }
    """
    records = parser.parse_string(json_str)
    # Exclude baseline deviation if developer is not in baseline; test core detection engine with standard baseline
    engine = DetectionEngine()
    # BaselineDeviationRule by default has empty allowed_principals (meaning any principal is ok unless configured)
    alerts = engine.analyze(records)
    # No high or critical alerts
    high_crit_alerts = [a for a in alerts if a.severity in [Severity.CRITICAL, Severity.HIGH]]
    assert len(high_crit_alerts) == 0


def test_high_risk_sequence_positive():
    parser = CloudTrailParser()
    events = [
        {
            "eventID": "elev-1",
            "eventTime": "2026-10-31T10:00:00Z",
            "eventName": "AttachUserPolicy",
            "requestParameters": {
                "userName": "target-user",
                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
            }
        },
        {
            "eventID": "key-1",
            "eventTime": "2026-10-31T10:15:00Z",
            "eventName": "CreateAccessKey",
            "requestParameters": {
                "userName": "target-user"
            }
        }
    ]
    records = parser.parse_string(str(events).replace("'", '"'))
    rule = PrivilegeEscalationThenPersistenceSequenceRule(time_window_minutes=60)
    alerts = rule.evaluate(records)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "CS-CT-SEQ-001"
    assert alerts[0].supporting_event_ids == ["elev-1", "key-1"]


def test_sequence_different_identities_no_correlation():
    parser = CloudTrailParser()
    events = [
        {
            "eventID": "elev-1",
            "eventTime": "2026-10-31T10:00:00Z",
            "eventName": "AttachUserPolicy",
            "requestParameters": {
                "userName": "user-alpha",
                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
            }
        },
        {
            "eventID": "key-1",
            "eventTime": "2026-10-31T10:10:00Z",
            "eventName": "CreateAccessKey",
            "requestParameters": {
                "userName": "user-beta"
            }
        }
    ]
    records = parser.parse_string(str(events).replace("'", '"'))
    rule = PrivilegeEscalationThenPersistenceSequenceRule(time_window_minutes=60)
    alerts = rule.evaluate(records)
    # Must NOT correlate because user-alpha != user-beta
    assert len(alerts) == 0


def test_sequence_outside_time_window_no_correlation():
    parser = CloudTrailParser()
    events = [
        {
            "eventID": "elev-1",
            "eventTime": "2026-10-31T08:00:00Z",
            "eventName": "AttachUserPolicy",
            "requestParameters": {
                "userName": "target-user",
                "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
            }
        },
        {
            "eventID": "key-1",
            "eventTime": "2026-10-31T11:00:00Z",  # 3 hours later (> 60 mins)
            "eventName": "CreateAccessKey",
            "requestParameters": {
                "userName": "target-user"
            }
        }
    ]
    records = parser.parse_string(str(events).replace("'", '"'))
    rule = PrivilegeEscalationThenPersistenceSequenceRule(time_window_minutes=60)
    alerts = rule.evaluate(records)
    assert len(alerts) == 0


def test_baseline_deviation_unapproved_region():
    parser = CloudTrailParser()
    json_str = """
    {
      "eventID": "ev-region",
      "eventTime": "2026-10-31T12:00:00Z",
      "eventName": "RunInstances",
      "awsRegion": "ap-southeast-1"
    }
    """
    records = parser.parse_string(json_str)
    profile = BaselineProfile(allowed_regions=["us-east-1"])
    rule = BaselineDeviationRule(profile)
    alerts = rule.evaluate(records)
    assert len(alerts) == 1
    assert alerts[0].rule_id == "CS-CT-BASE-001"
    assert "Region 'ap-southeast-1' is outside approved regions" in alerts[0].explanation


def test_baseline_deviation_security_impairment_action():
    parser = CloudTrailParser()
    json_str = """
    {
      "eventID": "ev-stop",
      "eventTime": "2026-10-31T12:00:00Z",
      "eventName": "StopLogging",
      "awsRegion": "us-east-1"
    }
    """
    records = parser.parse_string(json_str)
    rule = BaselineDeviationRule()
    alerts = rule.evaluate(records)
    assert len(alerts) == 1
    assert alerts[0].severity == Severity.HIGH
    assert "StopLogging" in alerts[0].explanation
