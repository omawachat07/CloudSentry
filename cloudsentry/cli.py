"""Command-line interface for CloudSentry security analysis."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Optional

# Ensure UTF-8 output on Windows consoles
if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

from cloudsentry.cloudtrail.parser import CloudTrailParser
from cloudsentry.correlation.correlator import FindingCorrelator
from cloudsentry.detection.baseline import BaselineAnalyzer
from cloudsentry.detection.engine import DetectionEngine
from cloudsentry.remediation.verifier import RemediationVerifier
from cloudsentry.reporting.html_reporter import HTMLReporter
from cloudsentry.reporting.json_reporter import JSONReporter
from cloudsentry.terraform.engine import TerraformEngine
from cloudsentry.version import __version__


def run_signature_demo(output_dir: Optional[Path] = None) -> None:
    """Executes the complete 'Operation Exposed Cloud' signature demonstration."""
    print("=" * 70)
    print(f"[CloudSentry v{__version__}] - Signature Scenario: Operation Exposed Cloud")
    print("=" * 70)

    scenario_dir = (
        Path(__file__).resolve().parent.parent / "scenarios" / "operation_exposed_cloud"
    )
    vuln_tf = scenario_dir / "scenario_vulnerable.tf"
    rem_tf = scenario_dir / "scenario_remediated.tf"
    ct_log = scenario_dir / "cloudtrail_events.json"
    baseline_file = scenario_dir / "baseline_profile.json"

    # Step 1: Preventative Terraform Scan
    print("\n[Step 1/5] Analyzing Vulnerable Terraform Infrastructure...")
    tf_engine = TerraformEngine()
    tf_findings = tf_engine.analyze_file(vuln_tf)
    print(f"  Found {len(tf_findings)} infrastructure security weaknesses:")
    for f in tf_findings:
        print(
            f"    - [{f.severity.value}] {f.rule_id} ({f.affected_resource}): {f.rule_name}"
        )

    # Step 2: Detective CloudTrail Analysis
    print("\n[Step 2/5] Ingesting and Parsing Synthetic CloudTrail Audit Logs...")
    ct_parser = CloudTrailParser()
    records = ct_parser.parse_file(ct_log)
    sorted_records = ct_parser.sort_chronologically(records)
    print(f"  Ingested {len(sorted_records)} normalized UTC audit events.")

    # Step 3: Suspicious Activity & Attack Sequence Detection
    print("\n[Step 3/5] Evaluating Suspicious Activity & Sequence Detection Engine...")
    det_engine = DetectionEngine()
    alerts = det_engine.analyze(sorted_records)
    print(f"  Triggered {len(alerts)} suspicious activity alerts:")
    for a in alerts:
        print(
            f"    - [{a.severity.value}] {a.rule_id}: {a.title} (Events: {', '.join(a.supporting_event_ids)})"
        )

    # Step 4: Baseline Deviation Analysis
    print("\n[Step 4/5] Evaluating Activity Against Documented Baseline...")
    baseline_analyzer = BaselineAnalyzer.from_file(baseline_file)
    deviations = baseline_analyzer.analyze(sorted_records)
    print(f"  Identified {len(deviations)} baseline deviations.")

    # Step 5: Preventative-Detective Correlation & Remediation Verification
    print("\n[Step 5/5] Correlating Findings & Verifying Remediated Baseline...")
    correlator = FindingCorrelator()
    correlated = correlator.correlate(tf_findings, alerts, sorted_records)

    verifier = RemediationVerifier(tf_engine)
    verifications, rem_findings, diff_text = verifier.verify_configurations(
        original_content=vuln_tf.read_text(encoding="utf-8"),
        remediated_content=rem_tf.read_text(encoding="utf-8"),
    )

    fixed_count = sum(1 for v in verifications if v.remediation_status.value == "FIXED")
    print(
        f"  Verification Result: {fixed_count}/{len(verifications)} findings confirmed FIXED."
    )
    for v in verifications:
        print(
            f"    - [{v.remediation_status.value}] {v.rule_id} on {v.resource_address}"
        )

    # Generate Reports
    out_path = output_dir or (Path.cwd() / "reports")
    out_path.mkdir(parents=True, exist_ok=True)

    json_reporter = JSONReporter()
    report_dict = json_reporter.generate_report(
        terraform_findings=tf_findings,
        detection_alerts=alerts,
        correlated_findings=correlated,
        verifications=verifications,
        metadata={"scenario": "Operation Exposed Cloud"},
    )
    json_file = out_path / "operation_exposed_cloud_report.json"
    json_file.write_text(json_reporter.to_json_string(report_dict), encoding="utf-8")

    html_reporter = HTMLReporter()
    html_content = html_reporter.generate_html(
        terraform_findings=tf_findings,
        detection_alerts=alerts,
        correlated_findings=correlated,
        verifications=verifications,
        scenario_title="Operation Exposed Cloud Audit Report",
    )
    html_file = out_path / "operation_exposed_cloud_report.html"
    html_file.write_text(html_content, encoding="utf-8")

    print(
        f"\n[+] Reports successfully generated:\n   - JSON: {json_file}\n   - HTML: {html_file}"
    )
    print("=" * 70)


def main() -> None:
    """Main CLI entrypoint."""
    parser = argparse.ArgumentParser(
        description="CloudSentry: Offline Cloud Security Posture and Detection Analysis"
    )
    parser.add_argument(
        "--version", action="version", version=f"CloudSentry {__version__}"
    )
    subparsers = parser.add_subparsers(dest="command")

    demo_parser = subparsers.add_parser(
        "demo", help="Run the complete signature demonstration scenario"
    )
    demo_parser.add_argument(
        "--out", type=str, default=None, help="Output directory for reports"
    )

    scan_tf = subparsers.add_parser(
        "scan-tf", help="Scan Terraform configuration files"
    )
    scan_tf.add_argument("path", type=str, help="Path to .tf file or directory")

    scan_ct = subparsers.add_parser("scan-ct", help="Analyze CloudTrail JSON log files")
    scan_ct.add_argument("path", type=str, help="Path to CloudTrail JSON file")

    args = parser.parse_args()

    if args.command == "demo" or not args.command:
        out_dir = Path(args.out) if hasattr(args, "out") and args.out else None
        run_signature_demo(out_dir)
    elif args.command == "scan-tf":
        engine = TerraformEngine()
        p = Path(args.path)
        findings = (
            engine.analyze_file(p) if p.is_file() else engine.analyze_directory(p)
        )
        print(f"Discovered {len(findings)} Terraform findings.")
        for f in findings:
            print(
                f"[{f.severity.value}] {f.rule_id} ({f.affected_resource}): {f.rule_name}"
            )
    elif args.command == "scan-ct":
        parser_ct = CloudTrailParser()
        records = parser_ct.parse_file(args.path)
        det_engine = DetectionEngine()
        alerts = det_engine.analyze(records)
        print(
            f"Discovered {len(alerts)} suspicious activity alerts in {len(records)} events."
        )
        for a in alerts:
            print(f"[{a.severity.value}] {a.rule_id}: {a.title}")


if __name__ == "__main__":
    main()
