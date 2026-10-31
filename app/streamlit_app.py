"""Streamlit analyst interface for CloudSentry."""
from __future__ import annotations

import json
from pathlib import Path

import streamlit as st

from cloudsentry.cloudtrail.parser import CloudTrailParser
from cloudsentry.correlation.correlator import FindingCorrelator
from cloudsentry.detection.baseline import BaselineAnalyzer
from cloudsentry.detection.engine import DetectionEngine
from cloudsentry.remediation.verifier import RemediationVerifier
from cloudsentry.reporting.html_reporter import HTMLReporter
from cloudsentry.reporting.json_reporter import JSONReporter
from cloudsentry.terraform.engine import TerraformEngine
from cloudsentry.version import __version__

# Configure Streamlit page
st.set_page_config(
    page_title="CloudSentry | Cloud Posture & Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom Styling
st.markdown(
    """
    <style>
    .metric-card {
        background-color: #1e222b;
        border: 1px solid #30363d;
        border-radius: 8px;
        padding: 16px;
        text-align: center;
        margin-bottom: 12px;
    }
    .metric-val {
        font-size: 28px;
        font-weight: 700;
        color: #58a6ff;
    }
    .metric-lbl {
        font-size: 13px;
        text-transform: uppercase;
        color: #8b949e;
    }
    .finding-box {
        background-color: #161b22;
        border-left: 4px solid #f85149;
        padding: 12px;
        border-radius: 4px;
        margin-bottom: 8px;
    }
    .evidence-tag {
        font-family: monospace;
        background: #21262d;
        padding: 2px 6px;
        border-radius: 4px;
        color: #79c0ff;
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# Paths to default scenarios
BASE_DIR = Path(__file__).resolve().parent.parent
SCENARIOS_DIR = BASE_DIR / "scenarios" / "operation_exposed_cloud"
DEFAULT_VULN_TF = SCENARIOS_DIR / "scenario_vulnerable.tf"
DEFAULT_REM_TF = SCENARIOS_DIR / "scenario_remediated.tf"
DEFAULT_CT = SCENARIOS_DIR / "cloudtrail_events.json"
DEFAULT_BASELINE = SCENARIOS_DIR / "baseline_profile.json"

# Initialize Session State
if "tf_findings" not in st.session_state:
    st.session_state.tf_findings = []
if "ct_records" not in st.session_state:
    st.session_state.ct_records = []
if "ct_alerts" not in st.session_state:
    st.session_state.ct_alerts = []
if "baseline_deviations" not in st.session_state:
    st.session_state.baseline_deviations = []
if "verifications" not in st.session_state:
    st.session_state.verifications = []
if "vuln_content" not in st.session_state:
    st.session_state.vuln_content = DEFAULT_VULN_TF.read_text(encoding="utf-8") if DEFAULT_VULN_TF.is_file() else ""
if "rem_content" not in st.session_state:
    st.session_state.rem_content = DEFAULT_REM_TF.read_text(encoding="utf-8") if DEFAULT_REM_TF.is_file() else ""
if "ct_content" not in st.session_state:
    st.session_state.ct_content = DEFAULT_CT.read_text(encoding="utf-8") if DEFAULT_CT.is_file() else ""
if "baseline_content" not in st.session_state:
    st.session_state.baseline_content = DEFAULT_BASELINE.read_text(encoding="utf-8") if DEFAULT_BASELINE.is_file() else ""


def run_full_pipeline():
    """Executes the complete analysis pipeline across loaded state content."""
    st.session_state.pipeline_error = None
    try:
        tf_engine = TerraformEngine()
        st.session_state.tf_findings = tf_engine.analyze_content(
            st.session_state.vuln_content, source_file="scenario_vulnerable.tf"
        )
    except Exception as e:
        st.session_state.pipeline_error = f"Terraform Scan Error: {e}"
        st.session_state.tf_findings = []
        return

    try:
        ct_parser = CloudTrailParser()
        records = ct_parser.parse_string(st.session_state.ct_content, source_name="cloudtrail_events.json")
        st.session_state.ct_records = ct_parser.sort_chronologically(records)
        det_engine = DetectionEngine()
        st.session_state.ct_alerts = det_engine.analyze(st.session_state.ct_records)
    except Exception as e:
        st.session_state.pipeline_error = f"CloudTrail Parsing Error: {e}"
        st.session_state.ct_records = []
        st.session_state.ct_alerts = []

    try:
        base_data = json.loads(st.session_state.baseline_content)
        from cloudsentry.core.models import BaselineProfile
        b_profile = BaselineProfile(**base_data)
        b_analyzer = BaselineAnalyzer(b_profile)
        st.session_state.baseline_deviations = b_analyzer.analyze(st.session_state.ct_records)
    except Exception:
        st.session_state.baseline_deviations = []

    try:
        verifier = RemediationVerifier(tf_engine)
        verifs, _, diff_str = verifier.verify_configurations(
            original_content=st.session_state.vuln_content,
            remediated_content=st.session_state.rem_content,
            original_file_name="vulnerable.tf",
            remediated_file_name="remediated.tf",
        )
        st.session_state.verifications = verifs
        st.session_state.diff_str = diff_str
    except Exception as e:
        st.session_state.verifications = []
        st.session_state.diff_str = ""


# Sidebar
with st.sidebar:
    st.title("🛡️ CloudSentry")
    st.caption(f"v{__version__} | Portfolio Project 4 of 9")
    st.markdown("---")
    
    st.subheader("⚡ Quick Actions")
    if st.button("🚀 Load 'Operation Exposed Cloud' Demo", use_container_width=True, type="primary"):
        st.session_state.vuln_content = DEFAULT_VULN_TF.read_text(encoding="utf-8")
        st.session_state.rem_content = DEFAULT_REM_TF.read_text(encoding="utf-8")
        st.session_state.ct_content = DEFAULT_CT.read_text(encoding="utf-8")
        st.session_state.baseline_content = DEFAULT_BASELINE.read_text(encoding="utf-8")
        run_full_pipeline()
        st.success("Loaded & Analyzed Operation Exposed Cloud!")

    st.markdown("---")
    st.markdown("**Core Capabilities:**")
    st.markdown("- 🏗️ Real HCL AST Parser")
    st.markdown("- 📜 CloudTrail Normalizer")
    st.markdown("- 🔍 Multi-Event Sequence Rule")
    st.markdown("- ⚖️ Baseline Deviation Analyzer")
    st.markdown("- 🔄 Before/After Verifier")


# Main Tabs Navigation
tabs = st.tabs([
    "📊 Overview",
    "🏗️ Terraform Scanner",
    "📜 CloudTrail Investigator",
    "🔍 Suspicious Detections",
    "⚖️ Baseline Analysis",
    "🔄 Remediation & Verification",
    "📑 Correlated Reports",
])

# If empty, run initial demo automatically
if not st.session_state.tf_findings and not st.session_state.get("pipeline_error"):
    run_full_pipeline()

if st.session_state.get("pipeline_error"):
    st.error(f"⚠️ {st.session_state.pipeline_error}")

# -----------------------------------------------------------------------------
# TAB 1: OVERVIEW
# -----------------------------------------------------------------------------
with tabs[0]:
    st.header("Executive Security Posture Overview")
    st.caption("Synthesized findings from static Infrastructure-as-Code and runtime CloudTrail audit logs.")

    c1, c2, c3, c4, c5 = st.columns(5)
    with c1:
        st.markdown(
            f'<div class="metric-card"><div class="metric-val" style="color: #f85149;">'
            f'{sum(1 for f in st.session_state.tf_findings if f.severity.value == "CRITICAL")}</div>'
            f'<div class="metric-lbl">Critical Weaknesses</div></div>',
            unsafe_allow_html=True,
        )
    with c2:
        st.markdown(
            f'<div class="metric-card"><div class="metric-val" style="color: #ff7b72;">'
            f'{sum(1 for f in st.session_state.tf_findings if f.severity.value == "HIGH")}</div>'
            f'<div class="metric-lbl">High Weaknesses</div></div>',
            unsafe_allow_html=True,
        )
    with c3:
        st.markdown(
            f'<div class="metric-card"><div class="metric-val" style="color: #58a6ff;">'
            f'{len(st.session_state.ct_records)}</div>'
            f'<div class="metric-lbl">Normalized Events</div></div>',
            unsafe_allow_html=True,
        )
    with c4:
        st.markdown(
            f'<div class="metric-card"><div class="metric-val" style="color: #f85149;">'
            f'{len(st.session_state.ct_alerts)}</div>'
            f'<div class="metric-lbl">Suspicious Alerts</div></div>',
            unsafe_allow_html=True,
        )
    with c5:
        fixed_count = sum(1 for v in st.session_state.verifications if v.remediation_status.value == "FIXED")
        total_verif = len(st.session_state.verifications)
        st.markdown(
            f'<div class="metric-card"><div class="metric-val" style="color: #3fb950;">'
            f'{fixed_count}/{total_verif}</div>'
            f'<div class="metric-lbl">Verified Remediations</div></div>',
            unsafe_allow_html=True,
        )

    st.markdown("### 🎯 Investigation Flow")
    st.info(
        "1. **Preventative Static Analysis**: Inspect Terraform resources for dangerous configurations (e.g. open SSH, public S3, wildcard IAM).\n"
        "2. **Detective Runtime Ingestion**: Correlate audit trail events (e.g. PutBucketPolicy, AuthorizeSecurityGroupIngress) to identify active exploitation.\n"
        "3. **Multi-Stage Attack Correlation**: Pinpoint attacker sequences (e.g., privilege escalation followed by access key generation).\n"
        "4. **Remediation Verification**: Re-evaluate the remediated configuration using the exact same rule engine to guarantee resolution."
    )

# -----------------------------------------------------------------------------
# TAB 2: TERRAFORM SCANNER
# -----------------------------------------------------------------------------
with tabs[1]:
    st.header("Terraform Configuration Security Scanner")
    st.caption("Real HCL2 parsing with AST evaluation, line mapping, and expression inspection.")

    uploaded_tf = st.file_uploader("Upload custom Terraform configuration (.tf)", type=["tf"], key="tf_uploader")
    if uploaded_tf:
        st.session_state.vuln_content = uploaded_tf.getvalue().decode("utf-8")
        if st.button("Re-scan Uploaded Terraform", type="primary"):
            run_full_pipeline()

    col_filter1, col_filter2 = st.columns(2)
    with col_filter1:
        sev_filter = st.multiselect(
            "Filter by Severity",
            options=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"],
            default=["CRITICAL", "HIGH", "MEDIUM"],
        )
    with col_filter2:
        search_query = st.text_input("Search findings by rule ID, resource, or text", "")

    filtered_findings = [
        f for f in st.session_state.tf_findings
        if f.severity.value in sev_filter
        and (
            search_query.lower() in f.rule_id.lower()
            or search_query.lower() in f.affected_resource.lower()
            or search_query.lower() in f.rule_name.lower()
        )
    ]

    st.markdown(f"**Found {len(filtered_findings)} matching finding(s):**")

    for f in filtered_findings:
        with st.expander(f"[{f.severity.value}] {f.rule_id} — {f.rule_name} ({f.affected_resource})"):
            c_left, c_right = st.columns([2, 1])
            with c_left:
                st.markdown(f"**Description:** {f.description}")
                st.markdown(f"**Security Impact:** {f.security_impact}")
                st.markdown(f"**Recommended Remediation:** `{f.recommended_remediation}`")
                st.markdown(f"**Source Line:** `Line {f.line_start or 'N/A'} - {f.line_end or 'N/A'}` in `{f.source_file}`")
                st.markdown(f"**Evidence:** `{f.evidence_text}`")
            with c_right:
                st.markdown(f"**Category:** `{f.category.value}`")
                st.markdown(f"**Confidence:** `{f.confidence.value}`")
                st.markdown(f"**Status:** `{f.status.value}`")
                if f.references:
                    st.markdown("**References:**")
                    for ref in f.references:
                        st.markdown(f"- <small>{ref}</small>", unsafe_allow_html=True)

# -----------------------------------------------------------------------------
# TAB 3: CLOUDTRAIL INVESTIGATOR
# -----------------------------------------------------------------------------
with tabs[2]:
    st.header("AWS CloudTrail Audit Log Investigator")
    st.caption("Normalized UTC events, schema validation, identity provenance, and raw record inspection.")

    uploaded_ct = st.file_uploader("Upload CloudTrail JSON log file", type=["json"], key="ct_uploader")
    if uploaded_ct:
        st.session_state.ct_content = uploaded_ct.getvalue().decode("utf-8")
        if st.button("Re-parse Uploaded CloudTrail", type="primary"):
            run_full_pipeline()

    f1, f2, f3 = st.columns(3)
    with f1:
        ev_filter = st.text_input("Filter by Event Name (e.g. PutBucketPolicy)", "")
    with f2:
        ident_filter = st.text_input("Filter by Principal / User (e.g. contractor-dev)", "")
    with f3:
        region_filter = st.text_input("Filter by AWS Region (e.g. us-east-1)", "")

    filtered_records = [
        r for r in st.session_state.ct_records
        if (not ev_filter or ev_filter.lower() in r.event_name.lower())
        and (not ident_filter or ident_filter.lower() in (r.user_name or r.arn or "").lower())
        and (not region_filter or region_filter.lower() in r.aws_region.lower())
    ]

    st.markdown(f"**Displaying {len(filtered_records)} Normalized Event(s) (Chronological Order):**")

    # Display clean table
    records_table = [
        {
            "UTC Timestamp": r.event_time.strftime("%Y-%m-%d %H:%M:%S"),
            "Event Name": r.event_name,
            "Principal": r.user_name or r.arn or r.principal_id or "Unknown",
            "Source IP": r.source_ip_address or "N/A",
            "Region": r.aws_region,
            "Event ID": r.event_id,
        }
        for r in filtered_records
    ]
    if records_table:
        st.dataframe(records_table, use_container_width=True)

    # Detailed inspector
    if filtered_records:
        selected_idx = st.selectbox(
            "Select an event to inspect full raw payload:",
            options=range(len(filtered_records)),
            format_func=lambda i: f"[{filtered_records[i].event_time.strftime('%H:%M:%S')}] {filtered_records[i].event_name} by {filtered_records[i].user_name or 'N/A'}",
        )
        st.json(filtered_records[selected_idx].raw_json)

# -----------------------------------------------------------------------------
# TAB 4: SUSPICIOUS DETECTIONS
# -----------------------------------------------------------------------------
with tabs[3]:
    st.header("Suspicious Cloud Activity & Attack Sequence Detection")
    st.caption("Multi-stage correlation, behavioral indicators, and MITRE ATT&CK for Cloud mapping.")

    for alert in st.session_state.ct_alerts:
        sev_color = "#f85149" if alert.severity.value == "CRITICAL" else "#ff7b72" if alert.severity.value == "HIGH" else "#d29922"
        with st.container():
            st.markdown(
                f"""
                <div style="border-left: 5px solid {sev_color}; background-color: #161b22; padding: 14px; border-radius: 6px; margin-bottom: 12px;">
                    <div style="display: flex; justify-content: space-between;">
                        <h4 style="margin: 0; color: #ffffff;">[{alert.severity.value}] {alert.title}</h4>
                        <span style="font-family: monospace; color: #58a6ff;">{alert.rule_id}</span>
                    </div>
                    <p style="margin: 8px 0; color: #c9d1d9;">{alert.explanation}</p>
                    <div style="font-size: 13px; color: #8b949e;">
                        <strong>Supporting Event IDs:</strong> {', '.join(f'<code>{eid}</code>' for eid in alert.supporting_event_ids)} | 
                        <strong>MITRE ATT&CK:</strong> <code>{alert.mitre_technique or 'N/A'}</code>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

# -----------------------------------------------------------------------------
# TAB 5: BASELINE ANALYSIS
# -----------------------------------------------------------------------------
with tabs[4]:
    st.header("Baseline Deviation Analysis")
    st.caption("Compare audit activity against approved regions, authorized principals, and sensitive APIs.")

    st.markdown("**Configured Baseline Profile:**")
    st.code(st.session_state.baseline_content, language="json")

    st.markdown(f"**Identified Deviations ({len(st.session_state.baseline_deviations)}):**")
    if not st.session_state.baseline_deviations:
        st.success("All observed events conform to the configured baseline profile.")
    else:
        for dev in st.session_state.baseline_deviations:
            with st.expander(f"⚠️ {dev.title} (Severity: {dev.severity.value})"):
                st.markdown(f"**Deviation Details:**\n{dev.explanation}")
                st.markdown(f"**Supporting Event IDs:** `{', '.join(dev.supporting_event_ids)}`")
                st.markdown(f"**Remediation Recommendation:** {dev.remediation}")

# -----------------------------------------------------------------------------
# TAB 6: REMEDIATION & VERIFICATION
# -----------------------------------------------------------------------------
with tabs[5]:
    st.header("Remediation & Independent Rule-Based Verification")
    st.caption("Verification results are derived by re-evaluating the remediated configuration using the exact same rule engine.")

    uploaded_rem = st.file_uploader(
        "Upload remediated Terraform configuration (.tf) to verify fixes:",
        type=["tf"],
        key="rem_uploader",
    )
    if uploaded_rem:
        st.session_state.rem_content = uploaded_rem.getvalue().decode("utf-8")
        if st.button("Re-evaluate Verification on Uploaded Remediated File", type="primary"):
            run_full_pipeline()
            st.rerun()

    if hasattr(st.session_state, "verifications") and st.session_state.verifications:
        v_col1, v_col2 = st.columns([3, 2])
        with v_col1:
            st.markdown("### Verification Status Breakdown")
            for v in st.session_state.verifications:
                status_color = "#3fb950" if v.remediation_status.value == "FIXED" else "#f85149"
                st.markdown(
                    f"""
                    <div style="border-left: 4px solid {status_color}; background-color: #161b22; padding: 10px; margin-bottom: 8px; border-radius: 4px;">
                        <span style="font-weight: bold; color: {status_color};">[{v.remediation_status.value}]</span>
                        <strong>{v.rule_id}</strong> on <code>{v.resource_address}</code><br>
                        <small style="color: #8b949e;">{v.explanation}</small>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

        with v_col2:
            st.markdown("### Configuration Diff (Proof of Fix)")
            diff_text = getattr(st.session_state, "diff_str", "")
            if diff_text:
                st.code(diff_text, language="diff")
            else:
                st.info("No unified diff available.")

# -----------------------------------------------------------------------------
# TAB 7: REPORTS
# -----------------------------------------------------------------------------
with tabs[6]:
    st.header("Export Security Audit Reports")
    st.caption("Generate complete, tamper-evident JSON and styled HTML reports.")

    correlator = FindingCorrelator()
    correlated = correlator.correlate(
        st.session_state.tf_findings,
        st.session_state.ct_alerts,
        st.session_state.ct_records,
    )

    json_reporter = JSONReporter()
    report_dict = json_reporter.generate_report(
        terraform_findings=st.session_state.tf_findings,
        detection_alerts=st.session_state.ct_alerts,
        correlated_findings=correlated,
        verifications=st.session_state.verifications,
        metadata={"session": "Interactive Analyst Session"},
    )
    json_output = json_reporter.to_json_string(report_dict)

    html_reporter = HTMLReporter()
    html_output = html_reporter.generate_html(
        terraform_findings=st.session_state.tf_findings,
        detection_alerts=st.session_state.ct_alerts,
        correlated_findings=correlated,
        verifications=st.session_state.verifications,
    )

    c_rep1, c_rep2 = st.columns(2)
    with c_rep1:
        st.download_button(
            label="💾 Download Structured JSON Report",
            data=json_output,
            file_name="cloudsentry_audit_report.json",
            mime="application/json",
            use_container_width=True,
        )
    with c_rep2:
        st.download_button(
            label="🌐 Download Standalone HTML Report",
            data=html_output,
            file_name="cloudsentry_audit_report.html",
            mime="text/html",
            use_container_width=True,
        )

    st.markdown("---")
    st.markdown("### Report Preview (JSON)")
    st.json(report_dict)
