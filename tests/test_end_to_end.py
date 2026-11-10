"""End-to-end integration test for 'Operation Exposed Cloud' demonstration."""

from pathlib import Path

from cloudsentry.cli import run_signature_demo
from cloudsentry.cloudtrail.parser import CloudTrailParser
from cloudsentry.detection.baseline import BaselineAnalyzer
from cloudsentry.detection.engine import DetectionEngine
from cloudsentry.remediation.verifier import RemediationVerifier
from cloudsentry.terraform.engine import TerraformEngine


def test_operation_exposed_cloud_e2e(tmp_path):
    scenario_dir = (
        Path(__file__).resolve().parent.parent / "scenarios" / "operation_exposed_cloud"
    )
    vuln_tf = scenario_dir / "scenario_vulnerable.tf"
    rem_tf = scenario_dir / "scenario_remediated.tf"
    ct_log = scenario_dir / "cloudtrail_events.json"
    baseline_file = scenario_dir / "baseline_profile.json"

    # 1. Terraform Analysis
    tf_engine = TerraformEngine()
    tf_findings = tf_engine.analyze_file(vuln_tf)
    assert len(tf_findings) == 9
    vuln_rules = {f.rule_id for f in tf_findings}
    assert "CS-TF-NET-001" in vuln_rules
    assert "CS-TF-IAM-003" in vuln_rules
    assert "CS-TF-S3-001" in vuln_rules
    assert "CS-TF-LOG-001" in vuln_rules

    # 2. CloudTrail Analysis
    ct_parser = CloudTrailParser()
    records = ct_parser.parse_file(ct_log)
    sorted_records = ct_parser.sort_chronologically(records)
    assert len(sorted_records) == 7

    # 3. Detection Engine
    det_engine = DetectionEngine()
    alerts = det_engine.analyze(sorted_records)
    alert_rules = {a.rule_id for a in alerts}
    assert "CS-CT-S3-001" in alert_rules
    assert "CS-CT-NET-001" in alert_rules
    assert "CS-CT-IAM-001" in alert_rules
    assert "CS-CT-SEQ-001" in alert_rules
    assert "CS-CT-LOG-001" in alert_rules or "CS-CT-BASE-001" in alert_rules

    # 4. Baseline Deviation
    baseline_analyzer = BaselineAnalyzer.from_file(baseline_file)
    deviations = baseline_analyzer.analyze(sorted_records)
    assert len(deviations) > 0

    # 5. Remediation Verification
    verifier = RemediationVerifier(tf_engine)
    verifications, rem_findings, diff_text = verifier.verify_configurations(
        vuln_tf.read_text(encoding="utf-8"),
        rem_tf.read_text(encoding="utf-8"),
    )
    assert len(verifications) == 9
    # All vulnerable findings should be fixed
    for v in verifications:
        assert v.remediation_status.value == "FIXED"
    assert len(rem_findings) == 0

    # 6. Run CLI signature demo with temp out dir
    run_signature_demo(tmp_path)
    assert (tmp_path / "operation_exposed_cloud_report.json").is_file()
    assert (tmp_path / "operation_exposed_cloud_report.html").is_file()
