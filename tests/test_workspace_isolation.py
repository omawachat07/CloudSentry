"""Tests for strict multi-workspace isolation in CloudSentry."""

import pytest

from cloudsentry.db.manager import DatabaseManager
from cloudsentry.reporting.multi_reporter import MultiReporter


@pytest.fixture
def db():
    """Provides a fresh isolated in-memory DatabaseManager."""
    return DatabaseManager(":memory:")


def test_cross_workspace_finding_isolation(db):
    """Scans and findings recorded in Workspace A must never bleed into Workspace B."""
    ws_a = db.create_workspace(name="Workspace Alpha", environment="Production")
    ws_b = db.create_workspace(name="Workspace Beta", environment="Staging")

    # Record scan in ws_a
    db.record_scan(
        workspace_id=ws_a["id"],
        scan_type="TERRAFORM",
        input_source="UPLOAD_FILES",
        uploaded_filenames=["infra_a.tf"],
        processed_count=1,
        ruleset_version="2.0.0",
        findings=[
            {
                "rule_id": "CS-TF-S3-001",
                "rule_name": "S3 Public ACL",
                "severity": "CRITICAL",
                "category": "STORAGE",
                "resource_address": "aws_s3_bucket.confidential_a",
            }
        ],
    )

    # Verify ws_a has 1 finding
    findings_a = db.get_findings(ws_a["id"])
    assert len(findings_a) == 1
    assert findings_a[0]["resource_address"] == "aws_s3_bucket.confidential_a"

    # Verify ws_b has 0 findings and 0 scans
    findings_b = db.get_findings(ws_b["id"])
    assert len(findings_b) == 0
    scans_b = db.list_scans(ws_b["id"])
    assert len(scans_b) == 0


def test_cross_workspace_status_update_isolation(db):
    """Modifying finding status in Workspace A does not affect Workspace B."""
    ws_a = db.create_workspace(name="Workspace Alpha", environment="Production")
    ws_b = db.create_workspace(name="Workspace Beta", environment="Staging")

    # Same finding signature in both workspaces
    finding_data = {
        "rule_id": "CS-TF-NET-001",
        "rule_name": "Inbound SSH Open",
        "severity": "HIGH",
        "category": "NETWORK",
        "resource_address": "aws_security_group.shared_name",
    }
    db.record_scan(
        ws_a["id"], "TERRAFORM", "UPLOAD", ["a.tf"], 1, "2.0.0", [finding_data]
    )
    db.record_scan(
        ws_b["id"], "TERRAFORM", "UPLOAD", ["b.tf"], 1, "2.0.0", [finding_data]
    )

    finding_a = db.get_findings(ws_a["id"])[0]
    finding_b = db.get_findings(ws_b["id"])[0]
    assert finding_b["status"] == "OPEN"

    # Update finding in ws_a to ACCEPTED_RISK
    db.update_finding_status(
        workspace_id=ws_a["id"],
        fingerprint=finding_a["fingerprint"],
        new_status="ACCEPTED_RISK",
        accepted_risk_reason="Approved exception for ws_a only",
    )

    # ws_a is ACCEPTED_RISK
    updated_a = db.get_findings(ws_a["id"])[0]
    assert updated_a["status"] == "ACCEPTED_RISK"

    # ws_b MUST remain OPEN
    fresh_b = db.get_findings(ws_b["id"])[0]
    assert fresh_b["status"] == "OPEN"
    assert fresh_b["accepted_risk_reason"] is None


def test_cross_workspace_baseline_isolation(db):
    """Baselines configured in Workspace A are completely separate from Workspace B."""
    ws_a = db.create_workspace(name="Workspace Alpha", environment="Production")
    ws_b = db.create_workspace(name="Workspace Beta", environment="Staging")

    # Save baseline in ws_a
    db.save_baseline(
        workspace_id=ws_a["id"],
        profile_name="Standard Corp Baseline",
        allowed_regions=["us-east-1"],
        allowed_principals=["admin-user"],
        allowed_roles=["SecOpsAdmin"],
        sensitive_unapproved_actions=["iam:CreateUser"],
    )

    baseline_a = db.get_baseline(ws_a["id"])
    baseline_b = db.get_baseline(ws_b["id"])

    assert baseline_a is not None
    assert baseline_a["allowed_regions"] == ["us-east-1"]
    # ws_b has no baseline configured yet
    assert baseline_b is None


def test_comparison_report_rejects_cross_workspace_scans(db):
    """MultiReporter.generate_scan_comparison_html must reject scans from disparate workspaces."""
    ws_a = db.create_workspace(name="Workspace Alpha", environment="Production")
    ws_b = db.create_workspace(name="Workspace Beta", environment="Staging")

    scan_a = {
        "id": "scan-aaa",
        "workspace_id": ws_a["id"],
        "findings": [{"rule_id": "CS-TF-S3-001", "resource_address": "bucket-a"}],
    }
    scan_b = {
        "id": "scan-bbb",
        "workspace_id": ws_b["id"],
        "findings": [{"rule_id": "CS-TF-S3-001", "resource_address": "bucket-b"}],
    }

    with pytest.raises(ValueError, match="Cross-workspace comparison prohibited"):
        MultiReporter.generate_scan_comparison_html(
            workspace=ws_a,
            scan_a=scan_a,
            scan_b=scan_b,
        )


def test_workspace_deletion_preserves_other_workspaces(db):
    """Deleting Workspace A leaves Workspace B and all its data intact."""
    ws_a = db.create_workspace(name="Workspace To Delete", environment="Dev")
    ws_b = db.create_workspace(name="Workspace To Retain", environment="Prod")

    db.record_scan(
        ws_a["id"],
        "TERRAFORM",
        "UPLOAD",
        ["a.tf"],
        1,
        "2.0.0",
        [{"rule_id": "CS-TF-S3-001", "resource_address": "bucket-a"}],
    )
    db.record_scan(
        ws_b["id"],
        "TERRAFORM",
        "UPLOAD",
        ["b.tf"],
        1,
        "2.0.0",
        [{"rule_id": "CS-TF-NET-001", "resource_address": "sg-b"}],
    )

    # Delete ws_a
    db.delete_workspace(ws_a["id"])

    # ws_a is gone
    assert db.get_workspace(ws_a["id"]) is None
    assert len(db.get_findings(ws_a["id"])) == 0

    # ws_b is completely preserved
    assert db.get_workspace(ws_b["id"]) is not None
    findings_b = db.get_findings(ws_b["id"])
    assert len(findings_b) == 1
    assert findings_b[0]["resource_address"] == "sg-b"
