"""Tests for JSON and HTML reporting."""
import json
from cloudsentry.core.models import (
    Confidence,
    EvaluationStatus,
    FindingCategory,
    Severity,
    TerraformFinding,
    VerificationStatus,
    RemediationVerification,
)
from cloudsentry.reporting.html_reporter import HTMLReporter
from cloudsentry.reporting.json_reporter import JSONReporter
from cloudsentry.version import __version__


def create_dummy_finding():
    return TerraformFinding(
        rule_id="CS-TF-S3-001",
        rule_name="S3 Public ACL",
        description="Public bucket <script>alert(1)</script>",
        severity=Severity.HIGH,
        category=FindingCategory.STORAGE,
        affected_resource="aws_s3_bucket.x",
        resource_type="aws_s3_bucket",
        resource_name="x",
        source_file="main.tf",
        resource_address="aws_s3_bucket.x",
        evidence_text="acl = 'public-read'",
        security_impact="Data breach",
        recommended_remediation="Set acl = 'private'",
        status=EvaluationStatus.CONFIRMED,
    )


def test_json_reporting_validity():
    finding = create_dummy_finding()
    reporter = JSONReporter()
    rep = reporter.generate_report([finding], [])
    json_str = reporter.to_json_string(rep)
    
    parsed = json.loads(json_str)
    assert parsed["report_metadata"]["tool_name"] == "CloudSentry"
    assert parsed["report_metadata"]["tool_version"] == __version__
    assert parsed["summary"]["terraform_findings_count"] == 1
    assert parsed["terraform_findings"][0]["rule_id"] == "CS-TF-S3-001"


def test_html_reporting_escapes_xss():
    finding = create_dummy_finding()
    reporter = HTMLReporter()
    html_out = reporter.generate_html([finding], [])

    # Must escape `<script>alert(1)</script>` into `&lt;script&gt;alert(1)&lt;/script&gt;`
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "CloudSentry" in html_out
    assert "CS-TF-S3-001" in html_out
