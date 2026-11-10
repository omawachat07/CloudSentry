"""Final practical acceptance validation tests for CloudSentry v2.0."""

from __future__ import annotations

from pathlib import Path
import pytest
from streamlit.testing.v1 import AppTest

from cloudsentry.cloudtrail.parser import CloudTrailParser
from cloudsentry.core.exceptions import CloudTrailParseError
from cloudsentry.core.models import Severity, VerificationStatus
from cloudsentry.correlation.correlator import FindingCorrelator
from cloudsentry.db.manager import get_db
from cloudsentry.detection.engine import DetectionEngine
from cloudsentry.remediation.verifier import RemediationVerifier
from cloudsentry.reporting.csv_reporter import CSVReporter
from cloudsentry.reporting.html_reporter import HTMLReporter
from cloudsentry.reporting.json_reporter import JSONReporter
from cloudsentry.rules_catalog import RuleCatalog
from cloudsentry.terraform.engine import TerraformEngine

SCENARIO_DIR = Path(__file__).resolve().parent.parent / "scenarios" / "acceptance_test"
VULN_TF_PATH = SCENARIO_DIR / "acceptance_vulnerable.tf"
REM_TF_PATH = SCENARIO_DIR / "acceptance_remediated.tf"
CT_JSON_PATH = SCENARIO_DIR / "acceptance_cloudtrail.json"


def test_acceptance_terraform_security_assessment() -> None:
    """Test 1: Terraform IaC security assessment & negative control validation."""
    engine = TerraformEngine()
    content = VULN_TF_PATH.read_text(encoding="utf-8")
    findings = engine.analyze_content(content, source_file="acceptance_vulnerable.tf")

    assert len(findings) == 6

    # 1. Verify S3 public access risk detected
    s3_findings = [f for f in findings if "public_data_bucket" in f.affected_resource]
    assert len(s3_findings) == 4
    s3_rule_ids = {f.rule_id for f in s3_findings}
    assert "CS-TF-S3-001" in s3_rule_ids  # Public ACL
    assert "CS-TF-S3-002" in s3_rule_ids  # Missing SSE
    assert "CS-TF-S3-003" in s3_rule_ids  # Disabled versioning
    assert "CS-TF-S3-004" in s3_rule_ids  # Missing PAB

    # 2. Verify Security Group exposing SSH to 0.0.0.0/0
    net_findings = [f for f in findings if f.rule_id == "CS-TF-NET-001"]
    assert len(net_findings) == 1
    assert "ssh_bastion_sg" in net_findings[0].affected_resource
    assert net_findings[0].severity == Severity.CRITICAL
    assert "0.0.0.0/0" in net_findings[0].evidence_text

    # 3. Verify IAM policy containing excessive wildcard permissions
    iam_findings = [f for f in findings if f.rule_id == "CS-TF-IAM-003"]
    assert len(iam_findings) == 1
    assert "wildcard_admin_policy" in iam_findings[0].affected_resource
    assert iam_findings[0].severity == Severity.CRITICAL
    assert "Action: '*'" in iam_findings[0].evidence_text

    # 4. Verify negative control: correctly configured secure resource has 0 findings
    secure_findings = [
        f for f in findings if "secure_vault_bucket" in f.affected_resource
    ]
    assert len(secure_findings) == 0

    # 5. Verify line numbers and remediation relevance
    for f in findings:
        assert f.line_start is not None and f.line_start > 0
        assert f.line_end is not None and f.line_end >= f.line_start
        assert len(f.recommended_remediation) > 10


def test_acceptance_cloudtrail_investigation() -> None:
    """Test 2: CloudTrail parser, UTC normalization, deduplication & stateful sequence correlation."""
    parser = CloudTrailParser()
    content = CT_JSON_PATH.read_text(encoding="utf-8")

    # Ingestion & deduplication
    records = parser.parse_string(content, source_name="acceptance_cloudtrail.json")
    # File has 7 raw records with 1 duplicate eventID 'acc-ev-005', so exactly 6 unique records
    assert len(records) == 6
    event_ids = [r.event_id for r in records]
    assert event_ids.count("acc-ev-005") == 1

    # UTC Timestamp normalization verification
    stop_logging_event = next(r for r in records if r.event_id == "acc-ev-006")
    # Original timestamp was 20:25:00+05:30 -> normalized UTC is 14:55:00Z
    assert stop_logging_event.event_time.hour == 14
    assert stop_logging_event.event_time.minute == 55
    assert stop_logging_event.event_time.tzinfo is not None

    # Principal identification
    assert all(r.user_name in ("admin-auditor", "contractor-dev") for r in records)

    # Detection Engine execution
    engine = DetectionEngine()
    alerts = engine.analyze(records)
    assert len(alerts) == 6
    alert_rules = {a.rule_id for a in alerts}

    # Verify individual detective alerts
    assert "CS-CT-S3-001" in alert_rules  # S3 bucket policy wildcard
    assert "CS-CT-NET-001" in alert_rules  # Ingress opened to 0.0.0.0/0
    assert "CS-CT-IAM-001" in alert_rules  # AdministratorAccess attached
    assert "CS-CT-IAM-002" in alert_rules  # Access key created
    assert "CS-CT-LOG-001" in alert_rules or "CS-CT-BASE-001" in alert_rules

    # Verify multi-stage attack sequence correlation: CS-CT-SEQ-001
    seq_alerts = [a for a in alerts if a.rule_id == "CS-CT-SEQ-001"]
    assert len(seq_alerts) == 1
    assert seq_alerts[0].severity == Severity.CRITICAL
    assert "acc-ev-004" in seq_alerts[0].supporting_event_ids
    assert "acc-ev-005" in seq_alerts[0].supporting_event_ids

    # Verify invalid JSON handling
    with pytest.raises(CloudTrailParseError):
        parser.parse_string("{ invalid json syntax ")


def test_acceptance_remediation_and_verification() -> None:
    """Test 3: Remediation verification against original vs corrected configuration."""
    tf_engine = TerraformEngine()
    verifier = RemediationVerifier(tf_engine)

    vuln_content = VULN_TF_PATH.read_text(encoding="utf-8")
    rem_content = REM_TF_PATH.read_text(encoding="utf-8")

    results, regressions, diff_str = verifier.verify_configurations(
        original_content=vuln_content,
        remediated_content=rem_content,
        original_file_name="acceptance_vulnerable.tf",
        remediated_file_name="acceptance_remediated.tf",
    )

    # All 6 original findings must be resolved
    assert len(results) == 6
    for r in results:
        assert r.remediation_status in (
            VerificationStatus.FIXED,
            VerificationStatus.FIXED_VERIFIED,
        )

    # No regressions introduced
    assert len(regressions) == 0

    # Diff proof-of-fix generated
    assert len(diff_str) > 50
    assert "-" in diff_str and "+" in diff_str


def test_acceptance_scan_history_and_reports() -> None:
    """Test 4: Deliverables export and SQLite persistence."""
    tf_engine = TerraformEngine()
    tf_findings = tf_engine.analyze_content(
        VULN_TF_PATH.read_text(encoding="utf-8"), "acceptance_vulnerable.tf"
    )

    ct_parser = CloudTrailParser()
    ct_records = ct_parser.parse_string(CT_JSON_PATH.read_text(encoding="utf-8"))
    det_engine = DetectionEngine()
    ct_alerts = det_engine.analyze(ct_records)

    correlator = FindingCorrelator()
    correlated = correlator.correlate(tf_findings, ct_alerts, ct_records)

    verifier = RemediationVerifier(tf_engine)
    verifs, _, _ = verifier.verify_configurations(
        VULN_TF_PATH.read_text(encoding="utf-8"),
        REM_TF_PATH.read_text(encoding="utf-8"),
    )

    # JSON Deliverable
    json_reporter = JSONReporter()
    rep_dict = json_reporter.generate_report(tf_findings, ct_alerts, correlated, verifs)
    assert "report_metadata" in rep_dict
    assert "summary" in rep_dict
    assert len(rep_dict["terraform_findings"]) == 6
    assert len(rep_dict["cloudtrail_alerts"]) == 6
    assert len(rep_dict["remediation_verifications"]) == 6

    # HTML Deliverable (XSS-safe)
    html_reporter = HTMLReporter()
    html_output = html_reporter.generate_html(
        tf_findings, ct_alerts, correlated, verifs
    )
    assert "<!DOCTYPE html>" in html_output
    assert "CloudSentry" in html_output
    assert "corp-customer-analytics-public" in html_output

    # CSV Deliverable
    csv_output = CSVReporter.generate_findings_csv(tf_findings)
    lines = [line for line in csv_output.strip().splitlines() if line.strip()]
    assert len(lines) == 7  # 1 header + 6 findings

    # SQLite Database scan tracking
    db = get_db()
    ws_list = db.list_workspaces()
    assert len(ws_list) >= 1
    ws_id = ws_list[0]["id"]

    scan_id = db.record_scan(
        workspace_id=ws_id,
        scan_type="ACCEPTANCE_VALIDATION",
        input_source="ACCEPTANCE_TEST",
        uploaded_filenames=["acceptance_vulnerable.tf", "acceptance_cloudtrail.json"],
        processed_count=len(ct_records) + 1,
        ruleset_version="2.0.0",
        findings=[f.model_dump() for f in tf_findings],
        errors_and_warnings=[],
        status="COMPLETED",
    )
    assert scan_id.startswith("scan-")

    scans = db.list_scans(workspace_id=ws_id)
    assert any(s["id"] == scan_id for s in scans)


def test_acceptance_rule_catalog_integrity() -> None:
    """Verify rule catalog contains exactly 17 preventative, 7 detective, and 24 unique rules."""
    catalog = RuleCatalog()
    prev = catalog.get_preventative_rules()
    det = catalog.get_detective_rules()
    all_rules = catalog.get_all_rules()

    assert len(prev) == 17
    assert len(det) == 7
    assert len(all_rules) == 24
    assert len({r.rule_id for r in all_rules}) == 24


def test_acceptance_ui_interaction_and_navigation() -> None:
    """Test 5: AppTest headless UI interaction, 9 tabs, zero exceptions."""
    app_path = Path(__file__).resolve().parent.parent / "app" / "streamlit_app.py"
    at = AppTest.from_file(str(app_path))
    at.run(timeout=15)

    assert not at.exception
    assert len(at.title) >= 1
    assert "CloudSentry" in at.title[0].value
    assert len(at.tabs) == 9

    expected_labels = [
        "Overview",
        "Terraform Scanner",
        "CloudTrail Investigator",
        "Detection Rules",
        "Baseline Analysis",
        "Remediation & Verification",
        "Scan History & Reports",
        "Demo Lab",
        "About & Diagnostics",
    ]
    assert [t.label for t in at.tabs] == expected_labels
