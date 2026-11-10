"""Tests for CloudSentry SQLite database integrity, triggers, and immutability."""

import sqlite3

import pytest

from cloudsentry.db.manager import DatabaseManager


@pytest.fixture
def db():
    """Provides a fresh isolated in-memory DatabaseManager."""
    return DatabaseManager(":memory:")


def test_foreign_keys_enabled(db):
    """Verify foreign keys are enabled on active connections."""
    with db.connection() as conn:
        cursor = conn.cursor()
        cursor.execute("PRAGMA foreign_keys")
        (fk_status,) = cursor.fetchone()
        assert fk_status == 1


def test_finding_history_immutability_direct_update_prevented(db):
    """Direct UPDATE on finding_history must be rejected by SQLite trigger."""
    ws = db.list_workspaces()[0]
    scan_id = db.record_scan(
        workspace_id=ws["id"],
        scan_type="TERRAFORM",
        input_source="UPLOAD_FILES",
        uploaded_filenames=["main.tf"],
        processed_count=1,
        ruleset_version="2.0.0",
        findings=[
            {
                "rule_id": "CS-TF-S3-001",
                "rule_name": "S3 Public ACL",
                "severity": "CRITICAL",
                "category": "STORAGE",
                "resource_address": "aws_s3_bucket.data",
                "source_file": "main.tf",
            }
        ],
    )
    assert scan_id is not None

    findings = db.get_findings(ws["id"])
    assert len(findings) == 1
    f = findings[0]
    history = db.get_finding_history(ws["id"], f["fingerprint"])
    assert len(history) >= 1
    history_id = history[0]["id"]

    # Attempt direct UPDATE statement via raw SQL
    with db.connection() as conn:
        cursor = conn.cursor()
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            cursor.execute(
                "UPDATE finding_history SET notes = 'Tampered' WHERE id = ?",
                (history_id,),
            )


def test_finding_history_immutability_direct_delete_prevented(db):
    """Direct DELETE on finding_history must be rejected by SQLite trigger."""
    ws = db.list_workspaces()[0]
    db.record_scan(
        workspace_id=ws["id"],
        scan_type="TERRAFORM",
        input_source="UPLOAD_FILES",
        uploaded_filenames=["main.tf"],
        processed_count=1,
        ruleset_version="2.0.0",
        findings=[
            {
                "rule_id": "CS-TF-S3-001",
                "rule_name": "S3 Public ACL",
                "severity": "CRITICAL",
                "category": "STORAGE",
                "resource_address": "aws_s3_bucket.data",
            }
        ],
    )

    findings = db.get_findings(ws["id"])
    f = findings[0]
    history = db.get_finding_history(ws["id"], f["fingerprint"])
    history_id = history[0]["id"]

    # Attempt direct DELETE statement via raw SQL
    with db.connection() as conn:
        cursor = conn.cursor()
        with pytest.raises(sqlite3.IntegrityError, match="immutable"):
            cursor.execute(
                "DELETE FROM finding_history WHERE id = ?",
                (history_id,),
            )


def test_finding_history_cascade_on_workspace_deletion(db):
    """Deleting a workspace cascades cleanly to its findings and history."""
    ws = db.create_workspace(name="Temp Deletion Test", environment="Dev")
    db.record_scan(
        workspace_id=ws["id"],
        scan_type="TERRAFORM",
        input_source="UPLOAD_FILES",
        uploaded_filenames=["temp.tf"],
        processed_count=1,
        ruleset_version="2.0.0",
        findings=[
            {
                "rule_id": "CS-TF-S3-001",
                "rule_name": "S3 Public ACL",
                "severity": "CRITICAL",
                "category": "STORAGE",
                "resource_address": "aws_s3_bucket.temp",
            }
        ],
    )

    findings = db.get_findings(ws["id"])
    assert len(findings) == 1
    f = findings[0]

    # Delete the workspace via DatabaseManager
    success = db.delete_workspace(ws["id"])
    assert success is True

    # Confirm workspace, findings, and history were wiped
    assert db.get_workspace(ws["id"]) is None
    assert len(db.get_findings(ws["id"])) == 0
    assert len(db.get_finding_history(ws["id"], f["fingerprint"])) == 0


def test_status_transition_validation(db):
    """update_finding_status must reject invalid status values."""
    ws = db.list_workspaces()[0]
    db.record_scan(
        workspace_id=ws["id"],
        scan_type="TERRAFORM",
        input_source="UPLOAD_FILES",
        uploaded_filenames=["main.tf"],
        processed_count=1,
        ruleset_version="2.0.0",
        findings=[
            {
                "rule_id": "CS-TF-S3-001",
                "rule_name": "S3 Public ACL",
                "severity": "CRITICAL",
                "category": "STORAGE",
                "resource_address": "aws_s3_bucket.data",
            }
        ],
    )
    finding = db.get_findings(ws["id"])[0]

    with pytest.raises(ValueError, match="Invalid finding status"):
        db.update_finding_status(
            workspace_id=ws["id"],
            fingerprint=finding["fingerprint"],
            new_status="RESOLVED_INVALID",
        )


def test_accepted_risk_requires_non_empty_reason(db):
    """ACCEPTED_RISK must fail if accepted_risk_reason is empty or missing."""
    ws = db.list_workspaces()[0]
    db.record_scan(
        workspace_id=ws["id"],
        scan_type="TERRAFORM",
        input_source="UPLOAD_FILES",
        uploaded_filenames=["main.tf"],
        processed_count=1,
        ruleset_version="2.0.0",
        findings=[
            {
                "rule_id": "CS-TF-S3-001",
                "rule_name": "S3 Public ACL",
                "severity": "CRITICAL",
                "category": "STORAGE",
                "resource_address": "aws_s3_bucket.data",
            }
        ],
    )
    finding = db.get_findings(ws["id"])[0]

    # Empty string reason
    with pytest.raises(ValueError, match="accepted_risk_reason"):
        db.update_finding_status(
            workspace_id=ws["id"],
            fingerprint=finding["fingerprint"],
            new_status="ACCEPTED_RISK",
            accepted_risk_reason="   ",
        )

    # Valid reason succeeds
    db.update_finding_status(
        workspace_id=ws["id"],
        fingerprint=finding["fingerprint"],
        new_status="ACCEPTED_RISK",
        accepted_risk_reason="Documented business exception SEC-2026-081",
    )
    updated = db.get_findings(ws["id"])[0]
    assert updated["status"] == "ACCEPTED_RISK"
    assert "SEC-2026-081" in updated["accepted_risk_reason"]


def test_record_scan_failed_status_does_not_sync_findings(db):
    """A scan marked FAILED or PARTIAL must not synchronize findings."""
    ws = db.list_workspaces()[0]
    scan_id = db.record_scan(
        workspace_id=ws["id"],
        scan_type="TERRAFORM",
        input_source="UPLOAD_FILES",
        uploaded_filenames=["corrupt.tf"],
        processed_count=1,
        ruleset_version="2.0.0",
        findings=[
            {
                "rule_id": "CS-TF-S3-001",
                "rule_name": "S3 Public ACL",
                "severity": "CRITICAL",
                "category": "STORAGE",
                "resource_address": "aws_s3_bucket.corrupt",
            }
        ],
        status="FAILED",
    )
    assert scan_id is not None
    # Findings should NOT be synced into active findings table
    findings = db.get_findings(ws["id"])
    corrupt_findings = [
        f for f in findings if f["resource_address"] == "aws_s3_bucket.corrupt"
    ]
    assert len(corrupt_findings) == 0


def test_record_scan_invalid_workspace_rejected(db):
    """record_scan must reject non-existent workspace IDs."""
    with pytest.raises(ValueError, match="Workspace .* does not exist"):
        db.record_scan(
            workspace_id="non-existent-ws-9999",
            scan_type="TERRAFORM",
            input_source="UPLOAD_FILES",
            uploaded_filenames=["test.tf"],
            processed_count=0,
            ruleset_version="2.0.0",
            findings=[],
        )
