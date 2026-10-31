"""Secure, injection-safe HTML report generator for CloudSentry."""
from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from cloudsentry.core.models import (
    CorrelatedFinding,
    DetectionAlert,
    RemediationVerification,
    Severity,
    TerraformFinding,
    VerificationStatus,
)
from cloudsentry.version import __version__


def esc(value: Any) -> str:
    """Escapes strings for safe inclusion into HTML, preventing XSS injection."""
    if value is None:
        return ""
    return html.escape(str(value))


def get_severity_badge_class(severity: Severity) -> str:
    """Returns CSS class for severity badge."""
    mapping = {
        Severity.CRITICAL: "badge-critical",
        Severity.HIGH: "badge-high",
        Severity.MEDIUM: "badge-medium",
        Severity.LOW: "badge-low",
        Severity.INFORMATIONAL: "badge-info",
    }
    return mapping.get(severity, "badge-info")


def get_status_badge_class(status: VerificationStatus) -> str:
    """Returns CSS class for verification status badge."""
    mapping = {
        VerificationStatus.FIXED: "badge-fixed",
        VerificationStatus.STILL_PRESENT: "badge-present",
        VerificationStatus.PARTIALLY_REMEDIATED: "badge-partial",
        VerificationStatus.UNKNOWN: "badge-unknown",
    }
    return mapping.get(status, "badge-unknown")


class HTMLReporter:
    """Generates styled, standalone HTML audit reports with zero external dependencies."""

    def generate_html(
        self,
        terraform_findings: List[TerraformFinding],
        detection_alerts: List[DetectionAlert],
        correlated_findings: Optional[List[CorrelatedFinding]] = None,
        verifications: Optional[List[RemediationVerification]] = None,
        scenario_title: str = "CloudSentry Security Audit Report",
    ) -> str:
        """Renders comprehensive HTML audit report."""
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        # Metrics
        crit_count = sum(1 for f in terraform_findings if f.severity == Severity.CRITICAL)
        high_count = sum(1 for f in terraform_findings if f.severity == Severity.HIGH)
        med_count = sum(1 for f in terraform_findings if f.severity == Severity.MEDIUM)
        
        fixed_count = sum(1 for v in (verifications or []) if v.remediation_status == VerificationStatus.FIXED)
        still_count = sum(1 for v in (verifications or []) if v.remediation_status == VerificationStatus.STILL_PRESENT)

        # Build Terraform Findings HTML rows
        tf_rows = []
        for idx, f in enumerate(terraform_findings, 1):
            sev_class = get_severity_badge_class(f.severity)
            line_str = f"L{f.line_start}-{f.line_end}" if f.line_start else "N/A"
            tf_rows.append(
                f"""
                <tr>
                    <td><strong>{idx}</strong></td>
                    <td><span class="badge {sev_class}">{esc(f.severity.value)}</span></td>
                    <td><code>{esc(f.rule_id)}</code><br><small><strong>{esc(f.rule_name)}</strong></small><br><small class="text-muted">{esc(f.description)}</small></td>
                    <td><code>{esc(f.affected_resource)}</code><br><small>{esc(f.source_file)} ({line_str})</small></td>
                    <td>
                        <div class="evidence-box"><strong>Evidence:</strong> {esc(f.evidence_text)}</div>
                        <div class="remediation-box"><strong>Remediation:</strong> {esc(f.recommended_remediation)}</div>
                    </td>
                </tr>
                """
            )

        # Build CloudTrail Alerts HTML rows
        ct_rows = []
        for idx, a in enumerate(detection_alerts, 1):
            sev_class = get_severity_badge_class(a.severity)
            eids = ", ".join(f"<code>{esc(e)}</code>" for e in a.supporting_event_ids)
            ct_rows.append(
                f"""
                <tr>
                    <td><strong>{idx}</strong></td>
                    <td><span class="badge {sev_class}">{esc(a.severity.value)}</span></td>
                    <td><code>{esc(a.rule_id)}</code><br><small>{esc(a.rule_name)}</small></td>
                    <td>{esc(a.title)}<br><small class="text-muted">{esc(a.explanation)}</small></td>
                    <td>{eids}</td>
                    <td><small>{esc(a.mitre_technique or 'N/A')}</small></td>
                </tr>
                """
            )

        # Build Remediation Verification HTML rows
        verif_rows = []
        if verifications:
            for idx, v in enumerate(verifications, 1):
                st_class = get_status_badge_class(v.remediation_status)
                verif_rows.append(
                    f"""
                    <tr>
                        <td><strong>{idx}</strong></td>
                        <td><code>{esc(v.rule_id)}</code><br><small>{esc(v.rule_name)}</small></td>
                        <td><code>{esc(v.resource_address)}</code></td>
                        <td><span class="badge {st_class}">{esc(v.remediation_status.value)}</span></td>
                        <td>{esc(v.explanation)}</td>
                    </tr>
                    """
                )

        # Assemble full document
        html_doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{esc(scenario_title)} - CloudSentry v{esc(__version__)}</title>
    <style>
        :root {{
            --bg: #0d1117;
            --surface: #161b22;
            --border: #30363d;
            --text-main: #c9d1d9;
            --text-muted: #8b949e;
            --primary: #58a6ff;
            --critical: #f85149;
            --high: #ff7b72;
            --medium: #d29922;
            --low: #3fb950;
            --fixed: #2ea043;
        }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            background-color: var(--bg);
            color: var(--text-main);
            margin: 0;
            padding: 24px;
            line-height: 1.5;
        }}
        .container {{
            max-width: 1200px;
            margin: 0 auto;
        }}
        header {{
            border-bottom: 1px solid var(--border);
            padding-bottom: 16px;
            margin-bottom: 24px;
        }}
        h1, h2, h3 {{ color: #ffffff; margin-top: 0; }}
        .header-meta {{
            color: var(--text-muted);
            font-size: 0.9em;
        }}
        .metric-cards {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 16px;
            margin-bottom: 32px;
        }}
        .card {{
            background: var(--surface);
            border: 1px solid var(--border);
            border-radius: 8px;
            padding: 16px;
            text-align: center;
        }}
        .card .number {{
            font-size: 2em;
            font-weight: bold;
            color: #fff;
        }}
        .card .label {{
            color: var(--text-muted);
            font-size: 0.85em;
            text-transform: uppercase;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-bottom: 32px;
            background: var(--surface);
            border-radius: 8px;
            overflow: hidden;
            border: 1px solid var(--border);
        }}
        th, td {{
            padding: 12px 16px;
            text-align: left;
            border-bottom: 1px solid var(--border);
            font-size: 0.9em;
        }}
        th {{
            background: #21262d;
            color: #f0f6fc;
        }}
        tr:hover {{
            background: #1f242c;
        }}
        code {{
            background: rgba(110, 118, 129, 0.2);
            padding: 2px 6px;
            border-radius: 4px;
            font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
            font-size: 0.85em;
            color: #79c0ff;
        }}
        .badge {{
            display: inline-block;
            padding: 4px 8px;
            border-radius: 12px;
            font-size: 0.75em;
            font-weight: bold;
            text-transform: uppercase;
        }}
        .badge-critical {{ background: rgba(248, 81, 73, 0.2); color: var(--critical); border: 1px solid var(--critical); }}
        .badge-high {{ background: rgba(255, 123, 114, 0.2); color: var(--high); border: 1px solid var(--high); }}
        .badge-medium {{ background: rgba(210, 153, 34, 0.2); color: var(--medium); border: 1px solid var(--medium); }}
        .badge-low {{ background: rgba(63, 185, 80, 0.2); color: var(--low); border: 1px solid var(--low); }}
        .badge-info {{ background: rgba(88, 166, 255, 0.2); color: var(--primary); border: 1px solid var(--primary); }}
        .badge-fixed {{ background: rgba(46, 160, 67, 0.25); color: #3fb950; border: 1px solid #3fb950; }}
        .badge-present {{ background: rgba(248, 81, 73, 0.25); color: #f85149; border: 1px solid #f85149; }}
        .badge-partial {{ background: rgba(210, 153, 34, 0.25); color: #d29922; border: 1px solid #d29922; }}
        .badge-unknown {{ background: rgba(139, 148, 158, 0.25); color: #8b949e; border: 1px solid #8b949e; }}
        .evidence-box {{
            background: #1c2128;
            padding: 6px 10px;
            border-left: 3px solid var(--high);
            margin-bottom: 6px;
            font-size: 0.85em;
        }}
        .remediation-box {{
            background: #1c2128;
            padding: 6px 10px;
            border-left: 3px solid var(--low);
            font-size: 0.85em;
        }}
        .text-muted {{ color: var(--text-muted); }}
        footer {{
            border-top: 1px solid var(--border);
            padding-top: 16px;
            font-size: 0.8em;
            color: var(--text-muted);
            text-align: center;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <h1>🛡️ {esc(scenario_title)}</h1>
            <div class="header-meta">
                Tool: <strong>CloudSentry v{esc(__version__)}</strong> | Generated: <strong>{esc(timestamp)}</strong> | Mode: <strong>Offline Security Analysis</strong>
            </div>
        </header>

        <div class="metric-cards">
            <div class="card">
                <div class="number" style="color: var(--critical);">{crit_count}</div>
                <div class="label">Critical Findings</div>
            </div>
            <div class="card">
                <div class="number" style="color: var(--high);">{high_count}</div>
                <div class="label">High Severity</div>
            </div>
            <div class="card">
                <div class="number" style="color: var(--medium);">{med_count}</div>
                <div class="label">Medium Severity</div>
            </div>
            <div class="card">
                <div class="number" style="color: var(--fixed);">{fixed_count}</div>
                <div class="label">Verified Remediations</div>
            </div>
            <div class="card">
                <div class="number">{len(detection_alerts)}</div>
                <div class="label">CloudTrail Detections</div>
            </div>
        </div>

        <h2>1. Infrastructure Security Findings (Terraform)</h2>
        <table>
            <thead>
                <tr>
                    <th style="width: 40px;">#</th>
                    <th style="width: 100px;">Severity</th>
                    <th style="width: 220px;">Rule</th>
                    <th style="width: 240px;">Resource</th>
                    <th>Evidence & Recommended Remediation</th>
                </tr>
            </thead>
            <tbody>
                {''.join(tf_rows) if tf_rows else '<tr><td colspan="5">No configuration weaknesses identified.</td></tr>'}
            </tbody>
        </table>

        <h2>2. Suspicious Cloud Activity & Sequence Detection (CloudTrail)</h2>
        <table>
            <thead>
                <tr>
                    <th style="width: 40px;">#</th>
                    <th style="width: 100px;">Severity</th>
                    <th style="width: 180px;">Rule ID</th>
                    <th>Detection Alert & Details</th>
                    <th style="width: 180px;">Supporting Event IDs</th>
                    <th style="width: 180px;">MITRE ATT&CK</th>
                </tr>
            </thead>
            <tbody>
                {''.join(ct_rows) if ct_rows else '<tr><td colspan="6">No suspicious audit events detected.</td></tr>'}
            </tbody>
        </table>

        <h2>3. Remediation & Verification Summary</h2>
        <table>
            <thead>
                <tr>
                    <th style="width: 40px;">#</th>
                    <th style="width: 200px;">Rule ID & Name</th>
                    <th style="width: 240px;">Resource Address</th>
                    <th style="width: 140px;">Verification Status</th>
                    <th>Verification Evidence</th>
                </tr>
            </thead>
            <tbody>
                {''.join(verif_rows) if verif_rows else '<tr><td colspan="5">Remediation verification not performed in this session.</td></tr>'}
            </tbody>
        </table>

        <footer>
            CloudSentry Portfolio Project 4 of 9 &bull; Offline Cloud Security Posture and Detection Analysis &bull; Real AST & CloudTrail Evaluation
        </footer>
    </div>
</body>
</html>
"""
        return html_doc
