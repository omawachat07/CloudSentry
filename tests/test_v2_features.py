"""Tests for CloudSentry v2.0 features: JSONL, safe archives, .tf.json, reporting, and full workflow."""

import io
import zipfile

import pytest

from cloudsentry.cloudtrail.parser import CloudTrailParser
from cloudsentry.core.archive import ArchiveSecurityError, safe_extract_zip
from cloudsentry.db.manager import DatabaseManager
from cloudsentry.detection.engine import DetectionEngine
from cloudsentry.remediation.verifier import RemediationVerifier
from cloudsentry.reporting.csv_reporter import CSVReporter
from cloudsentry.reporting.multi_reporter import MultiReporter
from cloudsentry.rules_catalog import RuleCatalog
from cloudsentry.terraform.engine import TerraformEngine
from cloudsentry.terraform.parser import TerraformParser


def test_cloudtrail_jsonl_parsing_and_fault_tolerance():
    parser = CloudTrailParser()
    jsonl_content = (
        '{"eventID": "rec-1", "eventTime": "2026-10-31T12:00:00Z", "eventName": "ListBuckets", "awsRegion": "us-east-1"}\n'
        "<<< MALFORMED LINE THAT SHOULD BE SKIPPED >>>\n"
        '{"eventID": "rec-2", "eventTime": "2026-10-31T12:05:00Z", "eventName": "DescribeInstances", "awsRegion": "us-east-1"}\n'
    )
    records = parser.parse_jsonl_string(jsonl_content, source_name="stream.jsonl")
    assert len(records) == 2
    assert records[0].event_id == "rec-1"
    assert records[1].event_id == "rec-2"
    assert len(parser.last_parse_warnings) >= 1
    assert "Line 2" in parser.last_parse_warnings[0]


def test_terraform_json_support():
    parser = TerraformParser()
    tf_json = """
    {
      "resource": [
        {
          "aws_s3_bucket": {
            "json_bucket": {
              "acl": "public-read"
            }
          }
        }
      ]
    }
    """
    parsed = parser.parse_string(tf_json, source_file="main.tf.json")
    assert len(parsed.resources) == 1
    res = parsed.resources[0]
    assert res.resource_type == "aws_s3_bucket"
    assert res.resource_name == "json_bucket"
    assert res.attributes.get("acl") == "public-read"

    engine = TerraformEngine()
    findings = engine.analyze_parsed_files([parsed])
    assert any(f.rule_id == "CS-TF-S3-001" for f in findings)


def test_safe_zip_archive_extraction(tmp_path):
    # Create valid ZIP
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w") as zf:
        zf.writestr(
            "module/main.tf", 'resource "aws_s3_bucket" "b" { acl = "private" }'
        )
        zf.writestr("module/vars.tf", 'variable "name" { default = "test" }')

    extracted = safe_extract_zip(zip_buffer.getvalue(), tmp_path / "extracted")
    assert len(extracted) == 2
    assert any(p.name == "main.tf" for p in extracted)


def test_safe_zip_path_traversal_detection(tmp_path):
    # Malicious ZIP containing relative path traversal
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, "w") as zf:
        zf.writestr("../../etc/passwd", "root:x:0:0:")

    with pytest.raises(ArchiveSecurityError) as exc_info:
        safe_extract_zip(zip_buffer.getvalue(), tmp_path / "sandbox")
    assert "Path traversal detected" in str(exc_info.value)


def test_csv_reporter():
    findings = [
        {
            "fingerprint": "abc12345",
            "rule_id": "CS-TF-S3-001",
            "rule_name": "S3 Public ACL",
            "severity": "CRITICAL",
            "category": "STORAGE",
            "resource_address": "aws_s3_bucket.data",
            "source_file": "main.tf",
            "line_start": 12,
            "line_end": 18,
            "status": "OPEN",
            "evidence_text": "acl = 'public-read'",
            "recommended_remediation": "Set acl = 'private'",
        }
    ]
    csv_str = CSVReporter.generate_findings_csv(findings)
    assert "Fingerprint,Rule ID,Rule Name" in csv_str
    assert (
        "abc12345,CS-TF-S3-001,S3 Public ACL,CRITICAL,STORAGE,aws_s3_bucket.data"
        in csv_str
    )


def test_multi_reporter_workspace_html():
    workspace = {
        "name": "Lab Workspace",
        "environment": "Lab",
        "account_alias": "lab-aws",
    }
    findings = [
        {
            "severity": "CRITICAL",
            "status": "OPEN",
            "rule_id": "CS-TF-S3-001",
            "resource_address": "aws_s3_bucket.data",
        }
    ]
    html_out = MultiReporter.generate_workspace_assessment_html(
        workspace=workspace, scans=[], findings=findings
    )
    assert "CloudSentry Workspace Security Posture Report" in html_out
    assert "Lab Workspace" in html_out
    assert "CS-TF-S3-001" in html_out


def test_multi_reporter_scan_comparison():
    workspace = {"name": "Test Env"}
    scan_a = {
        "id": "scan-1",
        "findings": [
            {"rule_id": "CS-TF-S3-001", "affected_resource": "aws_s3_bucket.a"}
        ],
    }
    scan_b = {
        "id": "scan-2",
        "findings": [
            {
                "rule_id": "CS-TF-S3-001",
                "affected_resource": "aws_s3_bucket.a",
            },  # Persistent
            {
                "rule_id": "CS-TF-NET-001",
                "affected_resource": "aws_security_group.b",
            },  # New
        ],
    }
    comp_html = MultiReporter.generate_scan_comparison_html(workspace, scan_a, scan_b)
    assert "CloudSentry Scan Comparison Report" in comp_html
    assert "NEW FINDING" in comp_html
    assert "PERSISTENT" in comp_html


def test_rule_catalog_indexed():
    catalog = RuleCatalog()
    all_rules = catalog.list_rules()
    assert len(all_rules) >= 22
    s3_rule = catalog.get_rule("CS-TF-S3-001")
    assert s3_rule is not None
    assert s3_rule.severity in ("HIGH", "CRITICAL")


def test_complete_end_to_end_v2_workflow(tmp_path):
    """Integration test verifying full lifecycle:
    IMPORT -> NORMALIZE -> DETECT -> INVESTIGATE -> RECORD FINDING -> REMEDIATE -> RESCAN -> VERIFY -> EXPORT REPORT
    """
    db = DatabaseManager(":memory:")
    ws = db.create_workspace("E2E Lab", "Complete workflow verification", "Lab")

    # 1. IMPORT & SCAN VULNERABLE TERRAFORM
    vuln_hcl = """
    resource "aws_s3_bucket" "test_vault" {
      bucket = "corp-confidential-vault"
      acl    = "public-read"
    }
    """
    tf_engine = TerraformEngine()
    findings = tf_engine.analyze_content(vuln_hcl, source_file="vault.tf")
    assert len(findings) >= 1
    assert any(f.rule_id == "CS-TF-S3-001" for f in findings)

    # 2. RECORD SCAN & FINDING
    scan_id_1 = db.record_scan(
        workspace_id=ws["id"],
        scan_type="TERRAFORM",
        input_source="UPLOAD",
        uploaded_filenames=["vault.tf"],
        processed_count=1,
        ruleset_version="2.0.0",
        findings=[f.model_dump() for f in findings],
    )
    ws_findings = db.get_findings(ws["id"])
    assert len(ws_findings) >= 1
    fp = ws_findings[0]["fingerprint"]
    assert ws_findings[0]["status"] == "OPEN"

    # 3. CLOUDTRAIL AUDIT NORMALIZE & DETECT
    ct_parser = CloudTrailParser()
    ct_log = """
    {
      "Records": [
        {
          "eventID": "ct-e2e-001",
          "eventTime": "2026-11-01T10:00:00Z",
          "eventName": "PutBucketPolicy",
          "eventSource": "s3.amazonaws.com",
          "awsRegion": "us-east-1",
          "userIdentity": {"userName": "contractor"},
          "requestParameters": {
            "bucketPolicy": {
              "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject"}]
            }
          }
        }
      ]
    }
    """
    records = ct_parser.parse_string(ct_log)
    assert len(records) == 1
    assert records[0].event_id == "ct-e2e-001"

    det_engine = DetectionEngine()
    alerts = det_engine.analyze(records)
    assert len(alerts) >= 1
    assert alerts[0].rule_id == "CS-CT-S3-001"

    # 4. REMEDIATE & RESCAN
    rem_hcl = """
    resource "aws_s3_bucket" "test_vault" {
      bucket = "corp-confidential-vault"
    }
    resource "aws_s3_bucket_public_access_block" "pab" {
      bucket = aws_s3_bucket.test_vault.id
      block_public_acls = true
      block_public_policy = true
    }
    """
    rem_findings = tf_engine.analyze_content(rem_hcl, source_file="vault_fixed.tf")
    scan_id_2 = db.record_scan(
        workspace_id=ws["id"],
        scan_type="TERRAFORM",
        input_source="UPLOAD",
        uploaded_filenames=["vault_fixed.tf"],
        processed_count=1,
        ruleset_version="2.0.0",
        findings=[f.model_dump() for f in rem_findings],
    )

    # 5. INDEPENDENT VERIFICATION
    verifier = RemediationVerifier(tf_engine)
    verifs, _, diff_str = verifier.verify_configurations(vuln_hcl, rem_hcl)
    acl_verif = next(v for v in verifs if v.rule_id == "CS-TF-S3-001")
    assert acl_verif.remediation_status.value in (
        "FIXED",
        "FIXED_VERIFIED",
        "PARTIALLY_REMEDIATED",
    )

    # Record verification in DB
    v_id = db.record_verification(
        workspace_id=ws["id"],
        original_scan_id=scan_id_1,
        remediated_scan_id=scan_id_2,
        finding_fingerprint=fp,
        rule_id="CS-TF-S3-001",
        resource_address="aws_s3_bucket.test_vault",
        status="FIXED_VERIFIED",
        evidence="ACL removed; public access block enforced",
        diff_summary=diff_str,
    )
    assert v_id.startswith("verif-")

    # Verify status changed in database
    final_findings = db.get_findings(ws["id"])
    target_f = next(f for f in final_findings if f["fingerprint"] == fp)
    assert target_f["status"] == "FIXED_VERIFIED"

    # 6. EXPORT ASSESSMENT REPORT
    html_report = MultiReporter.generate_workspace_assessment_html(
        workspace=ws,
        scans=[db.get_scan(scan_id_1), db.get_scan(scan_id_2)],
        findings=final_findings,
        verifications=db.list_verifications(ws["id"]),
    )
    assert "CloudSentry Workspace Security Posture Report" in html_report
    assert "FIXED_VERIFIED" in html_report
