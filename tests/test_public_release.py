"""Comprehensive automated regression tests for CloudSentry Public Product UX & Security Release."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

import pytest
from streamlit.testing.v1 import AppTest

from cloudsentry.core.exceptions import UploadSecurityError
from cloudsentry.core.upload_security import (
    UploadRateLimiter,
    cleanup_abandoned_temp_dirs,
    sanitize_filename,
    session_temp_dir,
    validate_uploaded_file,
)
from cloudsentry.db.manager import DatabaseManager


def test_public_release_navigation_and_tab_structure() -> None:
    """Verifies the exact 7 customer-facing tabs and total absence of internal About/Diagnostics tab."""
    app_path = Path(__file__).resolve().parent.parent / "app" / "streamlit_app.py"
    at = AppTest.from_file(str(app_path))
    at.run(timeout=15)

    assert not at.exception
    assert len(at.tabs) == 7

    expected_tabs = [
        "Overview",
        "Terraform Security",
        "CloudTrail Analysis",
        "Security Rules",
        "Baseline Policies",
        "Remediation & Verification",
        "Assessment History & Reports",
    ]
    actual_tabs = [t.label for t in at.tabs]
    assert actual_tabs == expected_tabs


def test_public_release_clean_first_use_overview(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Verifies clean first-use experience without synthetic pre-loaded data."""
    # Run in hosted public mode to guarantee zero pre-existing scan records
    monkeypatch.setenv("CLOUDSENTRY_DEPLOYMENT_MODE", "HOSTED_PUBLIC")

    app_path = Path(__file__).resolve().parent.parent / "app" / "streamlit_app.py"
    at = AppTest.from_file(str(app_path))
    at.run(timeout=15)

    assert not at.exception

    # Check title and exact subtitle / description in markdown
    all_markdown = " ".join(m.value for m in at.markdown)

    assert "CloudSentry" in all_markdown
    assert "Cloud Security Assessment & Investigation" in all_markdown
    assert (
        "Assess Terraform infrastructure and investigate AWS CloudTrail records to identify cloud security weaknesses."
        in all_markdown
    )

    # Check two primary user action cards
    assert "1. Start Terraform Assessment" in all_markdown
    assert "2. Investigate CloudTrail Records" in all_markdown

    # Check exact empty scan string when no scans exist (rendered via st.info)
    all_info = " ".join(i.value for i in at.info)
    assert "No assessments yet." in all_info


def test_public_release_complete_absence_of_internal_content() -> None:
    """Verifies portfolio grid, interview deep dives, and internal paths are removed."""
    app_path = Path(__file__).resolve().parent.parent / "app" / "streamlit_app.py"
    at = AppTest.from_file(str(app_path))
    at.run(timeout=15)

    all_text = " ".join(
        [m.value for m in at.markdown]
        + [c.value for c in at.caption]
        + [t.label for t in at.tabs]
    )

    # 1. No About & Diagnostics tab
    assert "About & Diagnostics" not in all_text

    # 2. No portfolio project references
    assert "TraceProof" not in all_text
    assert "CaseTrace" not in all_text
    assert "PhishLens" not in all_text
    assert "BinaryScope" not in all_text
    assert "IntelGraph" not in all_text
    assert "BountyPilot" not in all_text
    assert "ModelGuard" not in all_text
    assert "DroidSleuth" not in all_text
    assert "Nine-project" not in all_text
    assert "Project 04 in 9-Project" not in all_text

    # 3. No interview deep dives
    assert "Technical Interview Deep Dives" not in all_text
    assert "Why Static AST Parsing Over Regular Expressions" not in all_text

    # 4. No internal test verification line in rule cards
    assert "Verification Tests:" not in all_text

    # 5. No sample testing button in sidebar
    sidebar_buttons = [b.label for b in at.sidebar.button]
    assert not any("Operation Exposed Cloud" in label for label in sidebar_buttons)


def test_hosted_public_mode_isolation(monkeypatch: pytest.MonkeyPatch) -> None:
    """Verifies that HOSTED_PUBLIC mode operates with an isolated in-memory DB and disclosure banner."""
    monkeypatch.setenv("CLOUDSENTRY_DEPLOYMENT_MODE", "HOSTED_PUBLIC")

    app_path = Path(__file__).resolve().parent.parent / "app" / "streamlit_app.py"
    at = AppTest.from_file(str(app_path))
    at.run(timeout=15)

    assert not at.exception

    # Check disclosure notice is rendered
    all_info = " ".join(info.value for info in at.info)
    assert (
        "Files uploaded to CloudSentry are transmitted to the hosted application server for temporary analysis."
        in all_info
    )

    # Check in-memory DB used in session state
    session_db = at.session_state.get("session_db")
    assert session_db is not None
    assert isinstance(session_db, DatabaseManager)
    assert str(session_db.db_path) == ":memory:"


def test_upload_security_size_limits() -> None:
    """Verifies size limit enforcement for local (10MB) and hosted (5MB) modes."""
    # 1MB valid payload
    valid_payload = b'resource "aws_s3_bucket" "b" {}\n'

    res = validate_uploaded_file(valid_payload, "test.tf", is_hosted=False)
    assert res.sanitized_filename == "test.tf"
    assert res.size_bytes == len(valid_payload)

    # Payload exceeding 10MB in local mode
    oversized_11mb = b"A" * (11 * 1024 * 1024)
    with pytest.raises(UploadSecurityError, match="exceeds maximum allowed limit"):
        validate_uploaded_file(oversized_11mb, "large.tf", is_hosted=False)

    # Payload exceeding 5MB in hosted mode
    oversized_6mb = b"A" * (6 * 1024 * 1024)
    with pytest.raises(UploadSecurityError, match="exceeds maximum allowed limit"):
        validate_uploaded_file(oversized_6mb, "large.tf", is_hosted=True)


def test_upload_security_extension_and_magic_bytes_allowlist() -> None:
    """Verifies rejection of unapproved extensions, executables, and shell scripts."""
    # Disallowed extensions
    with pytest.raises(UploadSecurityError, match="Unsupported file extension"):
        validate_uploaded_file(b"content", "exploit.exe")

    with pytest.raises(UploadSecurityError, match="Unsupported file extension"):
        validate_uploaded_file(b"content", "script.sh")

    with pytest.raises(UploadSecurityError, match="Unsupported file extension"):
        validate_uploaded_file(b"content", "payload.py")

    # Windows PE executable magic bytes
    with pytest.raises(UploadSecurityError, match="Binary executable"):
        validate_uploaded_file(b"MZ\x90\x00\x03\x00\x00\x00", "fake.tf")

    # Linux ELF executable magic bytes
    with pytest.raises(UploadSecurityError, match="Binary executable"):
        validate_uploaded_file(b"\x7fELF\x02\x01\x01\x00", "fake.json")

    # Mach-O executable magic bytes
    with pytest.raises(UploadSecurityError, match="Binary executable"):
        validate_uploaded_file(b"\xca\xfe\xba\xbe\x00\x00", "fake.zip")

    # Shell shebang
    with pytest.raises(UploadSecurityError, match="Binary executable"):
        validate_uploaded_file(b"#!/bin/bash\nrm -rf /", "fake.tf")


def test_upload_security_content_integrity() -> None:
    """Verifies content integrity checks for Terraform, JSON, and JSONL."""
    # Terraform with null byte
    with pytest.raises(UploadSecurityError, match="null bytes"):
        validate_uploaded_file(b'resource "s3" {\x00}', "test.tf")

    # Terraform non-UTF-8
    with pytest.raises(UploadSecurityError, match="valid UTF-8"):
        validate_uploaded_file(b"\xff\xfe\x00\x00bad", "test.tf")

    # Valid JSON
    valid_json = b'{"Records": [{"eventName": "Test"}]}'
    res_json = validate_uploaded_file(valid_json, "cloudtrail.json")
    assert res_json.extension == ".json"

    # Malformed JSON
    with pytest.raises(UploadSecurityError, match="Malformed JSON"):
        validate_uploaded_file(b'{"Records": [bad json}', "cloudtrail.json")

    # Valid JSONL
    valid_jsonl = b'{"eventName": "Ev1"}\n{"eventName": "Ev2"}\n'
    res_jsonl = validate_uploaded_file(valid_jsonl, "cloudtrail.jsonl")
    assert res_jsonl.extension == ".jsonl"

    # Malformed JSONL
    with pytest.raises(UploadSecurityError, match="Malformed JSONL"):
        validate_uploaded_file(b'{"eventName": "Ev1"}\nnot_a_json\n', "bad.jsonl")


def test_upload_security_zip_traversal_and_bomb() -> None:
    """Verifies safe archive validation, path traversal rejection, and bomb limits."""
    # Safe zip
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("main.tf", 'resource "aws_s3_bucket" "b" {}\n')
    safe_zip_bytes = buf.getvalue()
    res_zip = validate_uploaded_file(safe_zip_bytes, "module.zip")
    assert res_zip.is_archive is True

    # Path traversal in zip
    buf_traversal = io.BytesIO()
    with zipfile.ZipFile(buf_traversal, "w") as zf:
        zf.writestr("../../etc/passwd", "root:x:0:0:::")
    with pytest.raises(UploadSecurityError, match="path traversal"):
        validate_uploaded_file(buf_traversal.getvalue(), "evil.zip")

    # Exceeding file count in zip (>100 files)
    buf_many = io.BytesIO()
    with zipfile.ZipFile(buf_many, "w") as zf:
        for i in range(105):
            zf.writestr(f"file_{i}.tf", "content")
    with pytest.raises(UploadSecurityError, match="exceeding limit of 100"):
        validate_uploaded_file(buf_many.getvalue(), "bomb.zip")


def test_safe_temp_dir_lifecycle() -> None:
    """Verifies that session_temp_dir creates and cleans up isolated directories."""
    created_path: Path | None = None
    with session_temp_dir(prefix="test_cs_") as td:
        created_path = td
        assert td.exists()
        assert td.is_dir()
        # Create a file inside
        (td / "subfile.txt").write_text("temporary data", encoding="utf-8")
        assert (td / "subfile.txt").exists()

    assert created_path is not None
    assert not created_path.exists()

    # Cleanup abandoned temp dirs returns an integer count without throwing
    cleaned_count = cleanup_abandoned_temp_dirs(max_age_seconds=86400)
    assert isinstance(cleaned_count, int)


def test_sanitize_filename() -> None:
    """Verifies filename sanitization strips directory separators and traversal patterns."""
    assert sanitize_filename("../../../etc/passwd.tf") == "passwd.tf"
    assert sanitize_filename("..\\..\\windows\\win.ini.json") == "win.ini.json"
    assert sanitize_filename("safe_main.tf") == "safe_main.tf"
    assert sanitize_filename("") != ""


def test_upload_rate_limiter() -> None:
    """Verifies rate limiting prevents abuse within sliding time window."""
    limiter = UploadRateLimiter(max_requests_per_window=3, window_seconds=10)
    client = "192.168.1.50"

    assert limiter.is_allowed(client) is True
    assert limiter.is_allowed(client) is True
    assert limiter.is_allowed(client) is True
    # 4th request exceeds threshold
    assert limiter.is_allowed(client) is False


def test_sidebar_cleanup_and_branding() -> None:
    """Verifies that sidebar contains only logo, operating status, and essential workspace metadata."""
    app_path = Path(__file__).resolve().parent.parent / "app" / "streamlit_app.py"
    at = AppTest.from_file(str(app_path))
    at.run(timeout=15)

    assert not at.exception

    # Sidebar has no duplicate st.title
    assert len(at.sidebar.title) == 0

    # Main content has the primary CloudSentry title
    assert len(at.title) >= 1
    assert "CloudSentry" in at.title[0].value

    sidebar_markdown = " ".join(m.value for m in at.sidebar.markdown)
    all_text = " ".join([m.value for m in at.markdown] + sidebar_markdown.split())

    # No Deployment Mode Settings in UI
    assert "Deployment Mode Settings" not in all_text
    assert "Select Deployment Mode:" not in all_text

    # No internal database filenames in sidebar
    assert "cloudsentry.db" not in sidebar_markdown

    # Essential workspace info is displayed
    assert "Environment:" in sidebar_markdown
    assert "Region:" in sidebar_markdown


def test_recent_assessments_internal_scans_isolation() -> None:
    """Verifies that internal validation records are excluded from default Recent Assessments view."""
    from cloudsentry.core.models import is_user_scan

    # Test classification function
    internal_scan = {
        "input_source": "ACCEPTANCE_TEST",
        "scan_type": "TERRAFORM",
    }
    user_scan = {
        "input_source": "USER_UPLOAD",
        "scan_type": "TERRAFORM",
    }
    fixture_scan = {
        "input_source": "SAMPLE_FIXTURE",
        "scan_type": "ACCEPTANCE_VALIDATION",
    }
    assert is_user_scan(internal_scan) is False
    assert is_user_scan(fixture_scan) is False
    assert is_user_scan(user_scan) is True

    # In local mode with a workspace containing no user assessments (e.g. Production Environment)
    app_path = Path(__file__).resolve().parent.parent / "app" / "streamlit_app.py"
    at = AppTest.from_file(str(app_path))
    at.run(timeout=15)

    assert not at.exception

    # Switch to Production Environment workspace which has no user uploads
    ws_options = at.sidebar.selectbox[0].options
    if len(ws_options) > 1:
        at.sidebar.selectbox[0].select(ws_options[1])
        at.run(timeout=15)
        assert not at.exception
        all_info = " ".join(i.value for i in at.info)
        assert "No assessments yet." in all_info


def test_manual_sample_files_end_to_end() -> None:
    """Verifies that all 5 sample files in samples/manual/operation_exposed_cloud parse and validate."""
    from cloudsentry.cloudtrail.parser import CloudTrailParser
    from cloudsentry.detection.engine import DetectionEngine
    from cloudsentry.remediation.verifier import RemediationVerifier
    from cloudsentry.terraform.engine import TerraformEngine

    samples_dir = (
        Path(__file__).resolve().parent.parent
        / "samples"
        / "manual"
        / "operation_exposed_cloud"
    )

    # 1. Vulnerable Terraform
    vuln_path = samples_dir / "vulnerable.tf"
    assert vuln_path.exists()
    vuln_bytes = vuln_path.read_bytes()
    val_res = validate_uploaded_file(vuln_bytes, vuln_path.name)
    assert val_res.sanitized_filename == "vulnerable.tf"
    tf_engine = TerraformEngine()
    vuln_findings = tf_engine.analyze_content(
        vuln_bytes.decode("utf-8"), source_file="vulnerable.tf"
    )
    assert len(vuln_findings) >= 5
    rule_ids = {f.rule_id for f in vuln_findings}
    assert "CS-TF-NET-001" in rule_ids  # Public SSH
    assert "CS-TF-IAM-003" in rule_ids  # Admin IAM

    # 2. Remediated Terraform & Verification
    rem_path = samples_dir / "remediated.tf"
    assert rem_path.exists()
    rem_bytes = rem_path.read_bytes()
    val_rem = validate_uploaded_file(rem_bytes, rem_path.name)
    assert val_rem.sanitized_filename == "remediated.tf"
    verifier = RemediationVerifier(tf_engine)
    verifs, rem_findings, diff_str = verifier.verify_configurations(
        original_content=vuln_bytes.decode("utf-8"),
        remediated_content=rem_bytes.decode("utf-8"),
        original_file_name="vulnerable.tf",
        remediated_file_name="remediated.tf",
    )
    assert len(verifs) > 0
    fixed_count = sum(
        1 for v in verifs if v.remediation_status.value in ("FIXED", "FIXED_VERIFIED")
    )
    assert fixed_count > 0

    # 3. CloudTrail Events (JSON)
    ct_json_path = samples_dir / "cloudtrail_events.json"
    assert ct_json_path.exists()
    ct_json_bytes = ct_json_path.read_bytes()
    val_ct_json = validate_uploaded_file(ct_json_bytes, ct_json_path.name)
    assert val_ct_json.sanitized_filename == "cloudtrail_events.json"
    ct_parser = CloudTrailParser()
    json_records = ct_parser.parse_string(ct_json_bytes.decode("utf-8"))
    assert len(json_records) > 0
    sorted_json_records = ct_parser.sort_chronologically(json_records)
    det_engine = DetectionEngine()
    json_alerts = det_engine.analyze(sorted_json_records)
    assert len(json_alerts) > 0

    # 4. CloudTrail Events (JSONL)
    ct_jsonl_path = samples_dir / "cloudtrail_events.jsonl"
    assert ct_jsonl_path.exists()
    ct_jsonl_bytes = ct_jsonl_path.read_bytes()
    val_ct_jsonl = validate_uploaded_file(ct_jsonl_bytes, ct_jsonl_path.name)
    assert val_ct_jsonl.sanitized_filename == "cloudtrail_events.jsonl"
    jsonl_records = ct_parser.parse_string(
        ct_jsonl_bytes.decode("utf-8"), source_name="cloudtrail_events.jsonl"
    )
    assert len(jsonl_records) > 0
    sorted_jsonl_records = ct_parser.sort_chronologically(jsonl_records)
    jsonl_alerts = det_engine.analyze(sorted_jsonl_records)
    assert len(jsonl_alerts) > 0

    # 5. Malformed CloudTrail (JSON) - Graceful failure handling
    malformed_path = samples_dir / "malformed_cloudtrail.json"
    assert malformed_path.exists()
    malformed_bytes = malformed_path.read_bytes()
    # Structural validation in upload security rejects malformed JSON upfront with UploadSecurityError
    with pytest.raises(UploadSecurityError, match="Malformed JSON syntax"):
        validate_uploaded_file(malformed_bytes, malformed_path.name)
