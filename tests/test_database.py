"""Tests for CloudSentry local SQLite persistence layer, workspaces, and finding lifecycle."""

import pytest

from cloudsentry.db.manager import DatabaseManager


@pytest.fixture
def test_db():
    """Provides an isolated in-memory DatabaseManager."""
    return DatabaseManager(":memory:")


def test_default_workspaces_seeded(test_db):
    workspaces = test_db.list_workspaces()
    assert len(workspaces) == 4
    names = {w["name"] for w in workspaces}
    assert "Personal AWS Lab" in names
    assert "Production Environment" in names
    assert "Development Environment" in names
    assert "Client Assessment" in names


def test_create_and_retrieve_workspace(test_db):
    new_ws = test_db.create_workspace(
        name="Security Audit 2026",
        description="Client cloud security review",
        environment="Assessment",
        account_alias="client-acct-01",
        default_region="us-west-2",
    )
    assert new_ws["id"] is not None
    assert new_ws["name"] == "Security Audit 2026"

    retrieved = test_db.get_workspace(new_ws["id"])
    assert retrieved is not None
    assert retrieved["name"] == "Security Audit 2026"
    assert retrieved["environment"] == "Assessment"


def test_record_scan_and_lifecycle_sync(test_db):
    ws = test_db.list_workspaces()[0]
    findings = [
        {
            "rule_id": "CS-TF-S3-001",
            "rule_name": "S3 Public ACL",
            "severity": "CRITICAL",
            "category": "STORAGE",
            "resource_address": "aws_s3_bucket.financial_data",
            "source_file": "storage.tf",
            "line_start": 10,
            "line_end": 20,
            "evidence_text": "acl = 'public-read'",
        }
    ]

    scan_id = test_db.record_scan(
        workspace_id=ws["id"],
        scan_type="TERRAFORM",
        input_source="UPLOAD_FILES",
        uploaded_filenames=["storage.tf"],
        processed_count=1,
        ruleset_version="2.0.0",
        findings=findings,
    )
    assert scan_id.startswith("scan-")

    # Verify scan record is retrievable
    scan_record = test_db.get_scan(scan_id)
    assert scan_record is not None
    assert scan_record["findings_count"] == 1
    assert scan_record["uploaded_filenames"] == ["storage.tf"]

    # Verify finding lifecycle was created
    stored_findings = test_db.get_findings(ws["id"])
    assert len(stored_findings) == 1
    f = stored_findings[0]
    assert f["status"] == "OPEN"
    assert f["rule_id"] == "CS-TF-S3-001"
    assert f["resource_address"] == "aws_s3_bucket.financial_data"

    # Verify initial history record
    hist = test_db.get_finding_history(ws["id"], f["fingerprint"])
    assert len(hist) == 1
    assert hist[0]["new_status"] == "OPEN"


def test_finding_status_transitions_and_audit_history(test_db):
    ws = test_db.list_workspaces()[0]
    findings = [
        {
            "rule_id": "CS-TF-NET-001",
            "rule_name": "Inbound SSH Open",
            "severity": "HIGH",
            "category": "NETWORK",
            "resource_address": "aws_security_group.ssh_sg",
        }
    ]
    test_db.record_scan(
        ws["id"], "TERRAFORM", "UPLOAD", ["net.tf"], 1, "2.0.0", findings
    )
    f = test_db.get_findings(ws["id"])[0]

    # Move to IN_PROGRESS
    test_db.update_finding_status(
        ws["id"],
        f["fingerprint"],
        "IN_PROGRESS",
        notes="Assigned to SecOps team",
        owner="alice",
    )
    updated_f = test_db.get_findings(ws["id"])[0]
    assert updated_f["status"] == "IN_PROGRESS"
    assert updated_f["owner"] == "alice"

    # Mark ACCEPTED_RISK
    test_db.update_finding_status(
        ws["id"],
        f["fingerprint"],
        "ACCEPTED_RISK",
        notes="Bastion requires internet access for emergency jumpbox",
        accepted_risk_reason="Compensating MFA and IP whitelisting configured",
    )
    risk_f = test_db.get_findings(ws["id"])[0]
    assert risk_f["status"] == "ACCEPTED_RISK"
    assert "Compensating MFA" in risk_f["accepted_risk_reason"]

    # Verify complete audit history
    hist = test_db.get_finding_history(ws["id"], f["fingerprint"])
    assert len(hist) == 3
    assert hist[0]["new_status"] == "OPEN"
    assert hist[1]["new_status"] == "IN_PROGRESS"
    assert hist[2]["new_status"] == "ACCEPTED_RISK"


def test_remediation_verification_lifecycle(test_db):
    ws = test_db.list_workspaces()[0]
    findings = [
        {
            "rule_id": "CS-TF-S3-001",
            "resource_address": "aws_s3_bucket.test",
            "severity": "CRITICAL",
        }
    ]
    scan_orig = test_db.record_scan(
        ws["id"], "TERRAFORM", "UPLOAD", ["main.tf"], 1, "2.0.0", findings
    )
    f = test_db.get_findings(ws["id"])[0]

    # Record verified fix
    verif_id = test_db.record_verification(
        workspace_id=ws["id"],
        original_scan_id=scan_orig,
        remediated_scan_id="scan-rem-001",
        finding_fingerprint=f["fingerprint"],
        rule_id="CS-TF-S3-001",
        resource_address="aws_s3_bucket.test",
        status="FIXED_VERIFIED",
        evidence="ACL updated to private",
        diff_summary="- acl = 'public-read'",
    )
    assert verif_id.startswith("verif-")

    # Verify finding status updated to FIXED_VERIFIED
    f_after = test_db.get_findings(ws["id"])[0]
    assert f_after["status"] == "FIXED_VERIFIED"


def test_reopen_finding_if_reappears(test_db):
    ws = test_db.list_workspaces()[0]
    findings = [
        {
            "rule_id": "CS-TF-S3-001",
            "resource_address": "aws_s3_bucket.test",
            "severity": "CRITICAL",
        }
    ]
    test_db.record_scan(
        ws["id"], "TERRAFORM", "UPLOAD", ["main.tf"], 1, "2.0.0", findings
    )
    f = test_db.get_findings(ws["id"])[0]

    # Verify fix
    test_db.record_verification(
        ws["id"],
        "orig",
        "rem",
        f["fingerprint"],
        "CS-TF-S3-001",
        "aws_s3_bucket.test",
        "FIXED_VERIFIED",
    )
    assert test_db.get_findings(ws["id"])[0]["status"] == "FIXED_VERIFIED"

    # Scan runs again and finding reappears
    test_db.record_scan(
        ws["id"], "TERRAFORM", "UPLOAD", ["main.tf"], 1, "2.0.0", findings
    )
    reopened_f = test_db.get_findings(ws["id"])[0]
    assert reopened_f["status"] == "REOPENED"


def test_baseline_persistence(test_db):
    ws = test_db.list_workspaces()[0]
    test_db.save_baseline(
        workspace_id=ws["id"],
        profile_name="Strict Lab Baseline",
        allowed_regions=["us-east-1", "eu-central-1"],
        allowed_principals=["audit-bot"],
        allowed_roles=[],
        sensitive_unapproved_actions=["StopLogging"],
        max_sequence_window_minutes=45,
        is_configured=True,
    )
    b = test_db.get_baseline(ws["id"])
    assert b is not None
    assert b["profile_name"] == "Strict Lab Baseline"
    assert "eu-central-1" in b["allowed_regions"]
    assert b["max_sequence_window_minutes"] == 45
    assert b["is_configured"] is True
