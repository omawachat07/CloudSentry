"""Tests verifying strict offline, zero-network, and zero-credential boundaries."""

from unittest.mock import patch

import pytest

from cloudsentry.cloudtrail.parser import CloudTrailParser
from cloudsentry.correlation.correlator import FindingCorrelator
from cloudsentry.db.manager import DatabaseManager
from cloudsentry.detection.engine import DetectionEngine
from cloudsentry.remediation.verifier import RemediationVerifier
from cloudsentry.reporting.csv_reporter import CSVReporter
from cloudsentry.reporting.multi_reporter import MultiReporter
from cloudsentry.rules_catalog import RuleCatalog
from cloudsentry.terraform.engine import TerraformEngine


@pytest.fixture(autouse=True)
def strict_network_block():
    """Patches socket.connect and socket.getaddrinfo to raise RuntimeError if called."""

    def forbidden(*args, **kwargs):
        raise RuntimeError(
            "CRITICAL VIOLATION: Network access attempted in offline mode!"
        )

    with (
        patch("socket.socket.connect", side_effect=forbidden),
        patch("socket.getaddrinfo", side_effect=forbidden),
    ):
        yield


def test_zero_network_during_full_pipeline(tmp_path):
    """Verifies that the entire CloudSentry lifecycle operates without network calls."""
    # 1. Database operations
    db = DatabaseManager(":memory:")
    ws = db.create_workspace(name="Offline Audit WS", environment="Sandbox")

    # 2. Terraform Parsing and Scanning
    tf_code = """
    resource "aws_s3_bucket" "test_vault" {
        bucket = "offline-test-bucket"
        acl    = "public-read"
    }
    """
    tf_engine = TerraformEngine()
    tf_findings = tf_engine.analyze_content(tf_code, source_file="test.tf")
    assert len(tf_findings) > 0

    # 3. CloudTrail Parsing and Detection
    ct_sample = """
    {
      "Records": [
        {
          "eventVersion": "1.08",
          "userIdentity": {
            "type": "IAMUser",
            "principalId": "AIDATEST123",
            "arn": "arn:aws:iam::123456789012:user/attacker",
            "accountId": "123456789012",
            "userName": "attacker"
          },
          "eventTime": "2026-03-01T12:00:00Z",
          "eventSource": "s3.amazonaws.com",
          "eventName": "PutBucketPolicy",
          "awsRegion": "us-east-1",
          "sourceIPAddress": "198.51.100.25",
          "requestParameters": {
            "bucketName": "offline-test-bucket"
          }
        }
      ]
    }
    """
    ct_parser = CloudTrailParser()
    ct_records = ct_parser.parse_string(ct_sample)
    assert len(ct_records) == 1
    det_engine = DetectionEngine()
    alerts = det_engine.analyze(ct_records)

    # 4. Correlation
    correlator = FindingCorrelator()
    correlated = correlator.correlate(tf_findings, alerts, ct_records)
    assert correlated is not None

    # 5. Database Scan Recording & Lifecycle
    scan_id = db.record_scan(
        workspace_id=ws["id"],
        scan_type="TERRAFORM",
        input_source="TEST_STRING",
        uploaded_filenames=["test.tf"],
        processed_count=1,
        ruleset_version="2.0.0",
        findings=[f.__dict__ for f in tf_findings],
    )
    assert scan_id is not None
    db_findings = db.get_findings(ws["id"])
    assert len(db_findings) > 0

    # 6. Remediation Verification
    fixed_tf_code = """
    resource "aws_s3_bucket" "test_vault" {
        bucket = "offline-test-bucket"
        acl    = "private"
    }
    """
    verifier = RemediationVerifier()
    verifications, new_findings, diff = verifier.verify_configurations(
        original_content=tf_code,
        remediated_content=fixed_tf_code,
    )
    assert len(verifications) > 0

    # 7. Reporting (CSV, HTML, MultiReporter)
    csv_out = CSVReporter.generate_findings_csv(db_findings)
    assert len(csv_out) > 0
    html_out = MultiReporter.generate_workspace_assessment_html(
        workspace=ws,
        scans=[db.get_scan(scan_id)],
        findings=db_findings,
    )
    assert "CloudSentry" in html_out

    # 8. Rule Catalog
    catalog = RuleCatalog()
    rules = catalog.list_rules()
    assert len(rules) >= 22


def test_no_aws_credential_environment_dependencies(monkeypatch):
    """Verifies that CloudSentry runs when AWS credentials are absent or dummy."""
    # Explicitly clear AWS credential env vars
    monkeypatch.delenv("AWS_ACCESS_KEY_ID", raising=False)
    monkeypatch.delenv("AWS_SECRET_ACCESS_KEY", raising=False)
    monkeypatch.delenv("AWS_SESSION_TOKEN", raising=False)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.delenv("AWS_DEFAULT_REGION", raising=False)

    # All core engines must instantiate and run without complaint
    db = DatabaseManager(":memory:")
    ws = db.list_workspaces()[0]
    assert ws is not None

    tf_engine = TerraformEngine()
    assert len(tf_engine.rules) > 0

    det_engine = DetectionEngine()
    assert len(det_engine.rules) > 0
