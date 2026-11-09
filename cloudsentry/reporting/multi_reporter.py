"""Multi-format assessment, comparison, lifecycle, and remediation reporter for CloudSentry."""

from __future__ import annotations

import html
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from cloudsentry.version import __version__


def escape_txt(val: Any) -> str:
    """Safely escapes text for inclusion in HTML reports."""
    if val is None:
        return ""
    return html.escape(str(val))


class MultiReporter:
    """Generates specialized reports: workspace assessment, scan comparison, lifecycle, and remediation."""

    @staticmethod
    def generate_workspace_assessment_html(
        workspace: Dict[str, Any],
        scans: List[Dict[str, Any]],
        findings: List[Dict[str, Any]],
        baseline: Optional[Dict[str, Any]] = None,
        verifications: Optional[List[Dict[str, Any]]] = None,
    ) -> str:
        """Produces a comprehensive HTML workspace security posture deliverable."""
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        crit_count = sum(
            1
            for f in findings
            if f.get("severity") == "CRITICAL" and f.get("status") != "FIXED_VERIFIED"
        )
        high_count = sum(
            1
            for f in findings
            if f.get("severity") == "HIGH" and f.get("status") != "FIXED_VERIFIED"
        )
        med_count = sum(
            1
            for f in findings
            if f.get("severity") == "MEDIUM" and f.get("status") != "FIXED_VERIFIED"
        )
        fixed_count = sum(1 for f in findings if f.get("status") == "FIXED_VERIFIED")

        findings_rows = ""
        for f in findings:
            sev = escape_txt(f.get("severity", "MEDIUM"))
            status = escape_txt(f.get("status", "OPEN"))
            rule_id = escape_txt(f.get("rule_id", ""))
            res = escape_txt(f.get("resource_address", ""))
            evidence = escape_txt(f.get("evidence_text", ""))
            owner = escape_txt(f.get("owner", "Unassigned"))
            findings_rows += f"""
            <tr>
                <td><span class="badge badge-{sev.lower()}">{sev}</span></td>
                <td><code>{rule_id}</code></td>
                <td><code>{res}</code></td>
                <td><span class="status-pill">{status}</span></td>
                <td>{owner}</td>
                <td><small>{evidence}</small></td>
            </tr>
            """

        verif_rows = ""
        if verifications:
            for v in verifications:
                v_res = escape_txt(v.get("resource_address", ""))
                v_rule = escape_txt(v.get("rule_id", ""))
                v_status = escape_txt(v.get("status", ""))
                v_time = escape_txt(v.get("verified_at", ""))
                verif_rows += f"""
                <tr>
                    <td><code>{v_rule}</code></td>
                    <td><code>{v_res}</code></td>
                    <td><b>{v_status}</b></td>
                    <td>{v_time}</td>
                </tr>
                """

        html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>CloudSentry Workspace Security Report - {
            escape_txt(workspace.get("name"))
        }</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #F1F5F8; color: #1C2B38; margin: 0; padding: 24px; }}
        .container {{ max-width: 1200px; margin: 0 auto; background: #FFFFFF; border: 1px solid #D9E2E8; border-radius: 6px; padding: 32px; box-shadow: 0 2px 4px rgba(0,0,0,0.05); }}
        .header {{ border-bottom: 2px solid #D9E2E8; padding-bottom: 20px; margin-bottom: 24px; }}
        .title {{ font-size: 24px; font-weight: 700; color: #142B40; }}
        .meta {{ font-size: 13px; color: #5F7382; margin-top: 6px; }}
        .metric-strip {{ display: flex; gap: 16px; margin: 24px 0; }}
        .metric-card {{ flex: 1; background: #E9F0F4; border: 1px solid #D9E2E8; border-radius: 4px; padding: 16px; }}
        .metric-num {{ font-size: 28px; font-weight: 700; color: #167887; }}
        .metric-label {{ font-size: 12px; font-weight: 600; text-transform: uppercase; color: #5F7382; margin-top: 4px; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 16px; font-size: 13px; }}
        th, td {{ border: 1px solid #D9E2E8; padding: 10px 12px; text-align: left; }}
        th {{ background: #E9F0F4; color: #1C2B38; font-weight: 600; }}
        code {{ font-family: "IBM Plex Mono", monospace; background: #E9F0F4; padding: 2px 4px; border-radius: 3px; }}
        .badge {{ padding: 3px 6px; border-radius: 3px; font-weight: 600; font-size: 11px; }}
        .badge-critical {{ background: #FDF2F2; color: #A63838; border: 1px solid #F0CDCD; }}
        .badge-high {{ background: #FDF5F2; color: #A34A32; border: 1px solid #F3D2C8; }}
        .badge-medium {{ background: #FDF9F0; color: #8A5F1C; border: 1px solid #ECDDBF; }}
        .status-pill {{ background: #E9F0F4; color: #1C2B38; padding: 2px 6px; border-radius: 10px; font-size: 11px; }}
        .footer {{ margin-top: 40px; border-top: 1px solid #D9E2E8; padding-top: 16px; font-size: 12px; color: #5F7382; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <div class="title">CloudSentry Workspace Security Posture Report</div>
            <div class="meta">
                Workspace: <b>{escape_txt(workspace.get("name"))}</b> &bull;
                Environment: <b>{escape_txt(workspace.get("environment"))}</b> &bull;
                Account Alias: <b>{
            escape_txt(workspace.get("account_alias") or "None")
        }</b> &bull;
                Generated: <b>{now_str}</b> &bull;
                Engine: <b>CloudSentry v{__version__}</b>
            </div>
        </div>

        <div class="metric-strip">
            <div class="metric-card"><div class="metric-num" style="color: #A63838;">{
            crit_count
        }</div><div class="metric-label">Open Critical</div></div>
            <div class="metric-card"><div class="metric-num" style="color: #A34A32;">{
            high_count
        }</div><div class="metric-label">Open High</div></div>
            <div class="metric-card"><div class="metric-num" style="color: #8A5F1C;">{
            med_count
        }</div><div class="metric-label">Open Medium</div></div>
            <div class="metric-card"><div class="metric-num" style="color: #285A46;">{
            fixed_count
        }</div><div class="metric-label">Verified Fixed</div></div>
        </div>

        <h3>Active Security Findings Lifecycle</h3>
        <table>
            <thead>
                <tr>
                    <th>Severity</th>
                    <th>Rule ID</th>
                    <th>Resource</th>
                    <th>Lifecycle Status</th>
                    <th>Owner</th>
                    <th>Evidence</th>
                </tr>
            </thead>
            <tbody>
                {
            findings_rows
            if findings_rows
            else '<tr><td colspan="6" style="text-align:center;">No findings recorded.</td></tr>'
        }
            </tbody>
        </table>

        {
            f'''
        <h3 style="margin-top: 32px;">Independent Remediation Verifications</h3>
        <table>
            <thead>
                <tr><th>Rule ID</th><th>Resource</th><th>Verification Status</th><th>Verified At</th></tr>
            </thead>
            <tbody>{verif_rows}</tbody>
        </table>
        '''
            if verifications
            else ""
        }

        <div class="footer">
            Deterministic local assessment by CloudSentry v{
            __version__
        }. Zero external AWS credentials or network API calls made.
        </div>
    </div>
</body>
</html>
"""
        return html_content

    @staticmethod
    def generate_scan_comparison_html(
        workspace: Dict[str, Any],
        scan_a: Dict[str, Any],
        scan_b: Dict[str, Any],
    ) -> str:
        """Compares two scans and reports new findings, resolved findings, and persistent findings."""
        ws_id = workspace.get("id")
        ws_a = scan_a.get("workspace_id")
        ws_b = scan_b.get("workspace_id")
        if ws_a and ws_b and ws_a != ws_b:
            raise ValueError(
                f"Cross-workspace comparison prohibited: Scan '{scan_a.get('id')}' belongs to workspace '{ws_a}' "
                f"while Scan '{scan_b.get('id')}' belongs to workspace '{ws_b}'."
            )
        if ws_id and ws_a and ws_a != ws_id:
            raise ValueError(
                f"Workspace mismatch: Scan '{scan_a.get('id')}' does not belong to target workspace '{ws_id}'."
            )
        if ws_id and ws_b and ws_b != ws_id:
            raise ValueError(
                f"Workspace mismatch: Scan '{scan_b.get('id')}' does not belong to target workspace '{ws_id}'."
            )

        findings_a = {
            f"{f.get('rule_id')}::{f.get('affected_resource') or f.get('resource_address')}": f
            for f in scan_a.get("findings", [])
        }
        findings_b = {
            f"{f.get('rule_id')}::{f.get('affected_resource') or f.get('resource_address')}": f
            for f in scan_b.get("findings", [])
        }

        keys_a = set(findings_a.keys())
        keys_b = set(findings_b.keys())

        new_keys = keys_b - keys_a
        resolved_keys = keys_a - keys_b
        persistent_keys = keys_a & keys_b

        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        def make_rows(
            keys: set[str],
            findings_dict: Dict[str, Any],
            badge_class: str,
            status_label: str,
        ) -> str:
            rows = ""
            for k in sorted(keys):
                item = findings_dict[k]
                r_id = escape_txt(item.get("rule_id", ""))
                r_res = escape_txt(
                    item.get("affected_resource") or item.get("resource_address", "")
                )
                r_sev = escape_txt(item.get("severity", "MEDIUM"))
                rows += f"""
                <tr>
                    <td><span class="badge {badge_class}">{status_label}</span></td>
                    <td>{r_sev}</td>
                    <td><code>{r_id}</code></td>
                    <td><code>{r_res}</code></td>
                </tr>
                """
            return rows

        new_rows = make_rows(new_keys, findings_b, "badge-critical", "NEW FINDING")
        resolved_rows = make_rows(
            resolved_keys, findings_a, "badge-positive", "RESOLVED"
        )
        persist_rows = make_rows(
            persistent_keys, findings_b, "badge-medium", "PERSISTENT"
        )

        html_out = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>CloudSentry Scan Comparison - {escape_txt(scan_a.get("id"))} vs {escape_txt(scan_b.get("id"))}</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #F1F5F8; color: #1C2B38; margin: 0; padding: 24px; }}
        .container {{ max-width: 1100px; margin: 0 auto; background: #FFFFFF; border: 1px solid #D9E2E8; border-radius: 6px; padding: 32px; }}
        .header {{ border-bottom: 2px solid #D9E2E8; padding-bottom: 16px; margin-bottom: 24px; }}
        .metric-strip {{ display: flex; gap: 16px; margin: 20px 0; }}
        .metric-card {{ flex: 1; background: #E9F0F4; border: 1px solid #D9E2E8; border-radius: 4px; padding: 14px; text-align: center; }}
        .metric-num {{ font-size: 24px; font-weight: 700; }}
        table {{ width: 100%; border-collapse: collapse; margin-top: 16px; font-size: 13px; }}
        th, td {{ border: 1px solid #D9E2E8; padding: 8px 12px; text-align: left; }}
        th {{ background: #E9F0F4; }}
        code {{ font-family: "IBM Plex Mono", monospace; background: #E9F0F4; padding: 2px 4px; border-radius: 3px; }}
        .badge {{ padding: 2px 6px; border-radius: 3px; font-weight: 600; font-size: 11px; }}
        .badge-critical {{ background: #FDF2F2; color: #A63838; }}
        .badge-positive {{ background: #F0F8F4; color: #285A46; }}
        .badge-medium {{ background: #FDF9F0; color: #8A5F1C; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h2>CloudSentry Scan Comparison Report</h2>
            <p>Workspace: <b>{escape_txt(workspace.get("name"))}</b> &bull; Base Scan: <b>{escape_txt(scan_a.get("id"))}</b> &bull; Target Scan: <b>{escape_txt(scan_b.get("id"))}</b> &bull; Compared: {now_str}</p>
        </div>
        <div class="metric-strip">
            <div class="metric-card"><div class="metric-num" style="color: #A63838;">{len(new_keys)}</div><div>New Findings</div></div>
            <div class="metric-card"><div class="metric-num" style="color: #285A46;">{len(resolved_keys)}</div><div>Resolved Findings</div></div>
            <div class="metric-card"><div class="metric-num" style="color: #8A5F1C;">{len(persistent_keys)}</div><div>Persistent Findings</div></div>
        </div>
        <h3>Comparison Details</h3>
        <table>
            <thead><tr><th>Change Status</th><th>Severity</th><th>Rule ID</th><th>Resource</th></tr></thead>
            <tbody>
                {new_rows}
                {resolved_rows}
                {persist_rows}
                {"" if (new_keys or resolved_keys or persistent_keys) else '<tr><td colspan="4" style="text-align:center;">No findings in either scan.</td></tr>'}
            </tbody>
        </table>
    </div>
</body>
</html>
"""
        return html_out
