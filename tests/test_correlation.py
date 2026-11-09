"""Tests for preventive and detective correlation."""

from cloudsentry.cloudtrail.parser import CloudTrailParser
from cloudsentry.correlation.correlator import FindingCorrelator
from cloudsentry.detection.engine import DetectionEngine
from cloudsentry.terraform.engine import TerraformEngine


def test_correlation_matching_resource():
    tf_engine = TerraformEngine()
    vuln_tf = """
    resource "aws_s3_bucket" "financial_records" {
      bucket = "corp-financial-records-prod"
      acl    = "public-read"
    }
    """
    tf_findings = tf_engine.analyze_content(vuln_tf)

    ct_parser = CloudTrailParser()
    ct_json = """
    {
      "eventID": "match-1",
      "eventTime": "2026-10-31T12:00:00Z",
      "eventName": "PutBucketPolicy",
      "requestParameters": {
        "bucketName": "corp-financial-records-prod",
        "bucketPolicy": {
          "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:*"}]
        }
      }
    }
    """
    records = ct_parser.parse_string(ct_json)
    det_engine = DetectionEngine()
    alerts = det_engine.analyze(records)

    correlator = FindingCorrelator()
    correlated = correlator.correlate(tf_findings, alerts, records)

    assert len(correlated) > 0
    # The S3 finding should be correlated with CONFIRMED_RESOURCE_MATCH
    matched = next(
        (c for c in correlated if c.correlation_type == "CONFIRMED_RESOURCE_MATCH"),
        None,
    )
    assert matched is not None
    assert len(matched.cloudtrail_alerts) > 0


def test_correlation_non_matching_resource():
    tf_engine = TerraformEngine()
    vuln_tf = """
    resource "aws_s3_bucket" "internal_archive" {
      bucket = "corp-internal-archive"
      acl    = "public-read"
    }
    """
    tf_findings = tf_engine.analyze_content(vuln_tf)

    ct_parser = CloudTrailParser()
    ct_json = """
    {
      "eventID": "unrelated-1",
      "eventTime": "2026-10-31T12:00:00Z",
      "eventName": "AuthorizeSecurityGroupIngress",
      "requestParameters": {
        "groupId": "sg-9999999",
        "cidrIp": "0.0.0.0/0",
        "fromPort": 22,
        "toPort": 22
      }
    }
    """
    records = ct_parser.parse_string(ct_json)
    det_engine = DetectionEngine()
    alerts = det_engine.analyze(records)

    correlator = FindingCorrelator()
    correlated = correlator.correlate(tf_findings, alerts, records)

    # For internal_archive bucket, correlation_type should be NONE
    for c in correlated:
        assert c.correlation_type == "NONE"
        assert len(c.cloudtrail_alerts) == 0
