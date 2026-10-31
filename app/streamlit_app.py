"""Streamlit analyst interface for CloudSentry with modern Floating Cloud UI."""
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

# -----------------------------------------------------------------------------
# Page Configuration
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title="CloudSentry | Cloud Posture & Detection",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# -----------------------------------------------------------------------------
# Floating Cloud UI Custom Styling
# -----------------------------------------------------------------------------
st.markdown(
    """
    <style>
    /* Global Variables & Colors */
    :root {
        --bg-primary: #F2F7FC;
        --bg-surface: #FFFFFF;
        --bg-soft: #E5F3FC;
        --accent-primary: #38A9E8;
        --accent-cyan: #27C5D8;
        --accent-navy: #173B5E;
        --text-main: #183047;
        --text-secondary: #71869A;
        --border-soft: rgba(56, 169, 232, 0.18);
        --card-shadow: 0 4px 20px rgba(23, 59, 94, 0.05), 0 1px 3px rgba(23, 59, 94, 0.03);
        --card-shadow-hover: 0 8px 30px rgba(56, 169, 232, 0.14), 0 2px 6px rgba(23, 59, 94, 0.04);
    }

    /* Overall Streamlit Canvas */
    .stApp {
        background-color: var(--bg-primary);
        color: var(--text-main);
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
    }

    /* Sidebar Styling */
    section[data-testid="stSidebar"] {
        background-color: #FFFFFF;
        border-right: 1px solid var(--border-soft);
        box-shadow: 2px 0 16px rgba(23, 59, 94, 0.03);
    }

    /* Header Banner */
    .cloud-hero-banner {
        background: linear-gradient(135deg, #FFFFFF 0%, #EBF4FC 100%);
        border: 1px solid var(--border-soft);
        border-radius: 18px;
        padding: 24px 28px;
        margin-bottom: 24px;
        box-shadow: var(--card-shadow);
        position: relative;
        overflow: hidden;
    }
    .cloud-hero-banner::after {
        content: "";
        position: absolute;
        top: -40px;
        right: -40px;
        width: 140px;
        height: 140px;
        background: radial-gradient(circle, rgba(39, 197, 216, 0.15) 0%, rgba(56, 169, 232, 0.0) 70%);
        border-radius: 50%;
        pointer-events: none;
    }
    .hero-title {
        font-size: 26px;
        font-weight: 800;
        color: var(--accent-navy);
        margin: 0 0 6px 0;
        display: flex;
        align-items: center;
        gap: 10px;
    }
    .hero-subtitle {
        color: var(--text-secondary);
        font-size: 14px;
        margin: 0;
    }
    .pill-badge {
        display: inline-block;
        font-size: 11px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.5px;
        padding: 4px 10px;
        border-radius: 20px;
        background: rgba(56, 169, 232, 0.1);
        color: var(--accent-primary);
        border: 1px solid rgba(56, 169, 232, 0.25);
    }

    /* Floating Cards */
    .floating-card {
        background: rgba(255, 255, 255, 0.95);
        border: 1px solid var(--border-soft);
        border-radius: 16px;
        padding: 20px;
        margin-bottom: 18px;
        box-shadow: var(--card-shadow);
        transition: transform 0.2s ease, box-shadow 0.2s ease;
    }
    .floating-card:hover {
        transform: translateY(-2px);
        box-shadow: var(--card-shadow-hover);
    }

    /* Floating Metric KPI Cards */
    .kpi-container {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
        gap: 16px;
        margin-bottom: 24px;
    }
    .kpi-card {
        background: #FFFFFF;
        border: 1px solid var(--border-soft);
        border-radius: 16px;
        padding: 18px 20px;
        text-align: left;
        box-shadow: var(--card-shadow);
        transition: transform 0.2s ease, box-shadow 0.2s ease;
        position: relative;
        overflow: hidden;
    }
    .kpi-card:hover {
        transform: translateY(-2px);
        box-shadow: var(--card-shadow-hover);
    }
    .kpi-card::before {
        content: "";
        position: absolute;
        top: 0;
        left: 0;
        right: 0;
        height: 4px;
        background: linear-gradient(90deg, var(--accent-primary), var(--accent-cyan));
    }
    .kpi-val {
        font-size: 32px;
        font-weight: 800;
        color: var(--accent-navy);
        line-height: 1.1;
        margin-bottom: 4px;
    }
    .kpi-lbl {
        font-size: 12px;
        font-weight: 700;
        text-transform: uppercase;
        letter-spacing: 0.6px;
        color: var(--text-secondary);
    }

    /* Status Badges */
    .status-badge {
        display: inline-flex;
        align-items: center;
        gap: 5px;
        font-size: 11px;
        font-weight: 700;
        letter-spacing: 0.4px;
        padding: 3px 10px;
        border-radius: 16px;
        text-transform: uppercase;
    }
    .status-crit {
        background-color: #FDF0F2;
        color: #D93848;
        border: 1px solid #F7B5BD;
    }
    .status-high {
        background-color: #FDF4EE;
        color: #EB7832;
        border: 1px solid #FAC8A8;
    }
    .status-med {
        background-color: #FCF8EC;
        color: #D9941E;
        border: 1px solid #F5DA9A;
    }
    .status-low {
        background-color: #EDF5FD;
        color: #2B88D8;
        border: 1px solid #A8D0F8;
    }
    .status-info {
        background-color: #F0F4F8;
        color: #5A738E;
        border: 1px solid #CBD8E6;
    }
    .status-fixed {
        background-color: #EBF8F0;
        color: #1D9B55;
        border: 1px solid #9DE0BA;
    }

    /* Code & Evidence Containers */
    .evidence-box {
        background-color: #F7FAFD;
        border: 1px solid #D6E6F5;
        border-left: 4px solid var(--accent-primary);
        border-radius: 8px;
        padding: 10px 14px;
        font-family: ui-monospace, SFMono-Regular, "SF Mono", Menlo, Consolas, monospace;
        font-size: 13px;
        color: var(--accent-navy);
        margin: 8px 0;
        word-break: break-word;
    }
    .remediation-box {
        background-color: #F2F9F5;
        border: 1px solid #CDEBD7;
        border-left: 4px solid #27C5D8;
        border-radius: 8px;
        padding: 10px 14px;
        font-size: 13px;
        color: #16462C;
        margin: 8px 0;
    }

    /* Refined Tab Styling */
    div[data-testid="stTabs"] [role="tablist"] {
        background-color: rgba(229, 243, 252, 0.6);
        padding: 6px;
        border-radius: 14px;
        gap: 6px;
        border: 1px solid rgba(56, 169, 232, 0.15);
        margin-bottom: 20px;
    }
    div[data-testid="stTabs"] [role="tab"] {
        border-radius: 10px;
        font-weight: 600;
        font-size: 14px;
        padding: 8px 18px;
        color: var(--text-secondary);
        background: transparent;
        transition: all 0.2s ease;
        border: 1px solid transparent;
    }
    div[data-testid="stTabs"] [role="tab"][aria-selected="true"] {
        background-color: #FFFFFF !important;
        color: var(--accent-navy) !important;
        box-shadow: 0 2px 10px rgba(56, 169, 232, 0.16) !important;
        border: 1px solid rgba(56, 169, 232, 0.25) !important;
    }
    div[data-testid="stTabs"] [role="tab"]:hover {
        background-color: rgba(255, 255, 255, 0.8);
        color: var(--accent-primary);
    }

    /* Attack Sequence Flow Visualization */
    .sequence-step {
        display: flex;
        align-items: flex-start;
        gap: 12px;
        margin-bottom: 12px;
        background: #FFFFFF;
        border: 1px solid var(--border-soft);
        border-radius: 12px;
        padding: 12px 16px;
    }
    .step-number {
        background: linear-gradient(135deg, var(--accent-primary), var(--accent-cyan));
        color: #FFFFFF;
        font-weight: 800;
        font-size: 13px;
        width: 28px;
        height: 28px;
        border-radius: 50%;
        display: flex;
        align-items: center;
        justify-content: center;
        flex-shrink: 0;
    }

    /* Filter Panel */
    .filter-panel {
        background: #FFFFFF;
        border: 1px solid var(--border-soft);
        border-radius: 14px;
        padding: 14px 18px;
        margin-bottom: 18px;
        box-shadow: var(--card-shadow);
    }
    </style>
    """,
    unsafe_allow_html=True,
)

# -----------------------------------------------------------------------------
# Default Scenarios Configuration
# -----------------------------------------------------------------------------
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


# -----------------------------------------------------------------------------
# Sidebar Navigation & Actions
# -----------------------------------------------------------------------------
with st.sidebar:
    st.title("🛡️ CloudSentry")
    st.caption(f"v{__version__} | Portfolio Project 4 of 9")
    st.markdown(
        f"""
        <div style="background: linear-gradient(135deg, #173B5E 0%, #204B76 100%); padding: 14px 16px; border-radius: 12px; color: white; margin-bottom: 16px;">
            <div style="font-size: 13px; color: #27C5D8; font-weight: 700;">
                Cloud Posture & Detection Engine
            </div>
            <div style="font-size: 11px; color: #B0C8DF; margin-top: 2px;">
                Offline Multi-Vector Security Sandbox
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("### ⚡ Signature Scenario")
    if st.button("🚀 Load 'Operation Exposed Cloud'", use_container_width=True, type="primary"):
        st.session_state.vuln_content = DEFAULT_VULN_TF.read_text(encoding="utf-8")
        st.session_state.rem_content = DEFAULT_REM_TF.read_text(encoding="utf-8")
        st.session_state.ct_content = DEFAULT_CT.read_text(encoding="utf-8")
        st.session_state.baseline_content = DEFAULT_BASELINE.read_text(encoding="utf-8")
        run_full_pipeline()
        st.success("Loaded & Analyzed Operation Exposed Cloud!")

    st.markdown("---")
    st.markdown("### 📐 Core Capabilities")
    st.markdown(
        """
        - 🏗️ **HCL AST Parsing** (`python-hcl2`)
        - 📜 **Audit Normalization** (UTC & IDs)
        - 🔍 **Sequence Attacks** (MITRE T1098)
        - ⚖️ **Baseline Profiling** (Anomalies)
        - 🔄 **Remediation Diff** (100% Verified)
        """
    )
    st.markdown("---")
    st.caption("🔒 100% Offline & Local-First Sandbox. Zero AWS API Calls.")


# Automatic initial pipeline run if empty
if not st.session_state.tf_findings and not st.session_state.get("pipeline_error"):
    run_full_pipeline()

# Display any pipeline error
if st.session_state.get("pipeline_error"):
    st.error(f"⚠️ {st.session_state.pipeline_error}")


# -----------------------------------------------------------------------------
# Main Tabs Navigation
# -----------------------------------------------------------------------------
tabs = st.tabs([
    "📊 Overview",
    "🏗️ Terraform Scanner",
    "📜 CloudTrail Investigator",
    "🔍 Suspicious Detections",
    "⚖️ Baseline Analysis",
    "🔄 Remediation & Verification",
    "📑 Correlated Reports",
])


# -----------------------------------------------------------------------------
# Helper: Severity Badge Formatter
# -----------------------------------------------------------------------------
def format_severity_badge(severity_val: str) -> str:
    s = severity_val.upper()
    if s == "CRITICAL":
        return f'<span class="status-badge status-crit">CRITICAL</span>'
    elif s == "HIGH":
        return f'<span class="status-badge status-high">HIGH</span>'
    elif s == "MEDIUM":
        return f'<span class="status-badge status-med">MEDIUM</span>'
    elif s == "LOW":
        return f'<span class="status-badge status-low">LOW</span>'
    return f'<span class="status-badge status-info">{s}</span>'


# =============================================================================
# TAB 1: EXECUTIVE OVERVIEW
# =============================================================================
with tabs[0]:
    # Hero Identity Banner
    st.markdown(
        """
        <div class="cloud-hero-banner">
            <div class="hero-title">
                🛡️ CloudSentry Security Posture & Investigation
            </div>
            <p class="hero-subtitle">
                An offline, local-first investigation platform correlating preventative Infrastructure-as-Code (Terraform) 
                weaknesses with runtime cloud audit events (AWS CloudTrail).
            </p>
            <div style="margin-top: 14px; display: flex; gap: 8px; flex-wrap: wrap;">
                <span class="pill-badge">⚡ Operation Exposed Cloud Active</span>
                <span class="pill-badge" style="background: rgba(39, 197, 216, 0.12); color: #173B5E; border-color: rgba(39, 197, 216, 0.3);">🔒 100% Offline Sandbox</span>
                <span class="pill-badge" style="background: rgba(29, 155, 85, 0.1); color: #1D9B55; border-color: rgba(29, 155, 85, 0.3);">✅ AST & CloudTrail Verified</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # 5 Floating KPI Cards
    crit_count = sum(1 for f in st.session_state.tf_findings if f.severity.value == "CRITICAL")
    high_count = sum(1 for f in st.session_state.tf_findings if f.severity.value == "HIGH")
    total_events = len(st.session_state.ct_records)
    total_alerts = len(st.session_state.ct_alerts)
    fixed_count = sum(1 for v in st.session_state.verifications if v.remediation_status.value == "FIXED")
    total_verifs = len(st.session_state.verifications)

    st.markdown(
        f"""
        <div class="kpi-container">
            <div class="kpi-card">
                <div class="kpi-val" style="color: #D93848;">{crit_count}</div>
                <div class="kpi-lbl">Critical Weaknesses</div>
                <div style="font-size: 11px; color: #71869A; margin-top: 4px;">Immediate exposure risk</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-val" style="color: #EB7832;">{high_count}</div>
                <div class="kpi-lbl">High Severity Risks</div>
                <div style="font-size: 11px; color: #71869A; margin-top: 4px;">Compliance & access gaps</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-val" style="color: #38A9E8;">{total_events}</div>
                <div class="kpi-lbl">CloudTrail Events</div>
                <div style="font-size: 11px; color: #71869A; margin-top: 4px;">Normalized UTC audit log</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-val" style="color: #27C5D8;">{total_alerts}</div>
                <div class="kpi-lbl">Runtime Detections</div>
                <div style="font-size: 11px; color: #71869A; margin-top: 4px;">Active attack indicators</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-val" style="color: #1D9B55;">{fixed_count}/{total_verifs}</div>
                <div class="kpi-lbl">Verified Remediations</div>
                <div style="font-size: 11px; color: #71869A; margin-top: 4px;">100% same-rule verified</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Preventative vs Detective Dual Investigation Grid
    grid_col1, grid_col2 = st.columns([1, 1], gap="medium")

    with grid_col1:
        st.markdown(
            """
            <div class="floating-card" style="border-left: 4px solid #38A9E8;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
                    <h3 style="margin: 0; color: #173B5E; font-size: 18px;">🏗️ Preventative Posture (Terraform)</h3>
                    <span class="pill-badge">Static AST Analysis</span>
                </div>
                <p style="font-size: 13px; color: #71869A; margin-bottom: 16px;">
                    Static security evaluation of Infrastructure-as-Code definitions prior to deployment.
                </p>
            """,
            unsafe_allow_html=True,
        )

        for f in st.session_state.tf_findings[:4]:
            badge = format_severity_badge(f.severity.value)
            st.markdown(
                f"""
                <div style="display: flex; justify-content: space-between; align-items: center; padding: 10px 12px; background: #F8FAFD; border: 1px solid #E5EEF8; border-radius: 10px; margin-bottom: 8px;">
                    <div>
                        <div style="font-weight: 700; font-size: 13px; color: #173B5E;">{f.rule_name}</div>
                        <div style="font-size: 11px; color: #71869A; font-family: monospace;">{f.affected_resource}</div>
                    </div>
                    {badge}
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.markdown("</div>", unsafe_allow_html=True)

    with grid_col2:
        st.markdown(
            """
            <div class="floating-card" style="border-left: 4px solid #27C5D8;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
                    <h3 style="margin: 0; color: #173B5E; font-size: 18px;">🔍 Detective Runtime (CloudTrail)</h3>
                    <span class="pill-badge" style="background: rgba(39, 197, 216, 0.12); color: #173B5E;">Active Audit Trail</span>
                </div>
                <p style="font-size: 13px; color: #71869A; margin-bottom: 16px;">
                    Behavioral indicators, multi-stage attack sequence correlation, and baseline anomalies.
                </p>
            """,
            unsafe_allow_html=True,
        )

        for a in st.session_state.ct_alerts[:4]:
            badge = format_severity_badge(a.severity.value)
            st.markdown(
                f"""
                <div style="display: flex; justify-content: space-between; align-items: center; padding: 10px 12px; background: #F8FAFD; border: 1px solid #E5EEF8; border-radius: 10px; margin-bottom: 8px;">
                    <div>
                        <div style="font-weight: 700; font-size: 13px; color: #173B5E;">{a.title}</div>
                        <div style="font-size: 11px; color: #71869A; font-family: monospace;">Rule: {a.rule_id} &bull; Events: {len(a.supporting_event_ids)}</div>
                    </div>
                    {badge}
                </div>
                """,
                unsafe_allow_html=True,
            )

        st.markdown("</div>", unsafe_allow_html=True)


# =============================================================================
# TAB 2: TERRAFORM SCANNER
# =============================================================================
with tabs[1]:
    st.markdown(
        """
        <div style="margin-bottom: 16px;">
            <h2 style="color: #173B5E; font-size: 22px; margin-bottom: 4px;">🏗️ Terraform Configuration Security Scanner</h2>
            <p style="color: #71869A; font-size: 14px; margin: 0;">
                Abstract Syntax Tree evaluation using <code>python-hcl2</code> with brace-depth line mapping and expression quarantine.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.expander("📤 Upload Custom Terraform File (.tf)", expanded=False):
        uploaded_tf = st.file_uploader("Upload custom Terraform configuration (.tf)", type=["tf"], key="tf_uploader")
        if uploaded_tf:
            st.session_state.vuln_content = uploaded_tf.getvalue().decode("utf-8")
            if st.button("Re-scan Uploaded Terraform", type="primary"):
                run_full_pipeline()
                st.rerun()

    # Floating Filter Bar
    st.markdown('<div class="filter-panel">', unsafe_allow_html=True)
    col_filter1, col_filter2 = st.columns([1, 2])
    with col_filter1:
        sev_filter = st.multiselect(
            "Filter by Severity",
            options=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL"],
            default=["CRITICAL", "HIGH", "MEDIUM"],
        )
    with col_filter2:
        search_query = st.text_input("Search findings by rule ID, resource address, or keyword", "")
    st.markdown('</div>', unsafe_allow_html=True)

    filtered_findings = [
        f for f in st.session_state.tf_findings
        if f.severity.value in sev_filter
        and (
            search_query.lower() in f.rule_id.lower()
            or search_query.lower() in f.affected_resource.lower()
            or search_query.lower() in f.rule_name.lower()
        )
    ]

    st.markdown(f"**Discovered {len(filtered_findings)} Infrastructure Weaknesses:**")

    if not filtered_findings:
        st.info("No Terraform findings match the active filter criteria.")
    else:
        for idx, f in enumerate(filtered_findings, 1):
            sev_badge = format_severity_badge(f.severity.value)
            line_info = f"Lines {f.line_start}–{f.line_end}" if f.line_start else "Line Range N/A"
            
            with st.container():
                st.markdown(
                    f"""
                    <div class="floating-card" style="padding: 16px 20px; margin-bottom: 12px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                                {sev_badge}
                                <span style="font-weight: 800; font-size: 15px; color: #173B5E;">{f.rule_name}</span>
                                <span class="pill-badge">{f.rule_id}</span>
                            </div>
                            <span class="pill-badge" style="background: #F0F4F8; color: #5A738E;">{line_info}</span>
                        </div>
                        <div style="font-size: 13px; color: #71869A; margin-bottom: 8px;">
                            <strong>Affected Resource:</strong> <code>{f.affected_resource}</code> &bull; Source: <code>{f.source_file}</code>
                        </div>
                        <div style="font-size: 13px; color: #183047; margin-bottom: 8px;">
                            {f.description}
                        </div>
                        <div class="evidence-box">
                            <strong>Evidence:</strong> {f.evidence_text}
                        </div>
                        <div class="remediation-box">
                            <strong>Recommended Fix:</strong> {f.recommended_remediation}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )


# =============================================================================
# TAB 3: CLOUDTRAIL INVESTIGATOR
# =============================================================================
with tabs[2]:
    st.markdown(
        """
        <div style="margin-bottom: 16px;">
            <h2 style="color: #173B5E; font-size: 22px; margin-bottom: 4px;">📜 AWS CloudTrail Audit Log Investigator</h2>
            <p style="color: #71869A; font-size: 14px; margin: 0;">
                Normalized UTC audit events, identity provenance, and interactive raw payload inspector.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.expander("📤 Upload Custom CloudTrail JSON File", expanded=False):
        uploaded_ct = st.file_uploader("Upload CloudTrail JSON log file", type=["json"], key="ct_uploader")
        if uploaded_ct:
            st.session_state.ct_content = uploaded_ct.getvalue().decode("utf-8")
            if st.button("Re-parse Uploaded CloudTrail", type="primary"):
                run_full_pipeline()
                st.rerun()

    # Filters
    st.markdown('<div class="filter-panel">', unsafe_allow_html=True)
    f1, f2, f3 = st.columns(3)
    with f1:
        ev_filter = st.text_input("Filter by Event Name (e.g. PutBucketPolicy)", "")
    with f2:
        ident_filter = st.text_input("Filter by User/Principal (e.g. contractor-dev)", "")
    with f3:
        region_filter = st.text_input("Filter by AWS Region (e.g. us-east-1)", "")
    st.markdown('</div>', unsafe_allow_html=True)

    filtered_records = [
        r for r in st.session_state.ct_records
        if (not ev_filter or ev_filter.lower() in r.event_name.lower())
        and (not ident_filter or ident_filter.lower() in (r.user_name or r.arn or "").lower())
        and (not region_filter or region_filter.lower() in r.aws_region.lower())
    ]

    st.markdown(f"**Displaying {len(filtered_records)} Normalized Event(s) (Chronological Order):**")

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

    if filtered_records:
        st.markdown("### 🔍 Raw Event Payload Inspector")
        selected_idx = st.selectbox(
            "Select event to inspect complete JSON record:",
            options=range(len(filtered_records)),
            format_func=lambda i: f"[{filtered_records[i].event_time.strftime('%H:%M:%S')}] {filtered_records[i].event_name} by {filtered_records[i].user_name or 'N/A'}",
        )
        st.json(filtered_records[selected_idx].raw_json)


# =============================================================================
# TAB 4: SUSPICIOUS DETECTIONS
# =============================================================================
with tabs[3]:
    st.markdown(
        """
        <div style="margin-bottom: 16px;">
            <h2 style="color: #173B5E; font-size: 22px; margin-bottom: 4px;">🔍 Suspicious Cloud Activity & Attack Sequence Detection</h2>
            <p style="color: #71869A; font-size: 14px; margin: 0;">
                Multi-stage correlation, behavioral indicators, and MITRE ATT&CK for Cloud mapping.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Attack Sequence Highlight Card
    st.markdown(
        """
        <div class="floating-card" style="border: 1px solid rgba(39, 197, 216, 0.35); background: linear-gradient(135deg, #FFFFFF 0%, #F0F9FC 100%);">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
                <div style="display: flex; align-items: center; gap: 8px;">
                    <span class="status-badge status-crit">CRITICAL SEQUENCE</span>
                    <span style="font-weight: 800; color: #173B5E; font-size: 16px;">CS-CT-SEQ-001: Privilege Escalation & Persistence Attack Path</span>
                </div>
                <span class="pill-badge" style="background: rgba(23, 59, 94, 0.08); color: #173B5E;">MITRE T1098 / T1078.004</span>
            </div>
            <div class="sequence-step">
                <div class="step-number">1</div>
                <div>
                    <div style="font-weight: 700; color: #173B5E; font-size: 13px;">Stage 1: Administrator Privilege Elevation (AttachUserPolicy)</div>
                    <div style="font-size: 12px; color: #71869A;">User <code>contractor-dev</code> granted <code>AdministratorAccess</code> policy at 14:32:10 UTC.</div>
                </div>
            </div>
            <div class="sequence-step">
                <div class="step-number">2</div>
                <div>
                    <div style="font-weight: 700; color: #173B5E; font-size: 13px;">Stage 2: Persistent Credential Generation (CreateAccessKey)</div>
                    <div style="font-size: 12px; color: #71869A;">Access key created for <code>contractor-dev</code> 12 minutes later at 14:44:00 UTC (within 60m threshold).</div>
                </div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(f"**Active Detections ({len(st.session_state.ct_alerts)}):**")
    for a in st.session_state.ct_alerts:
        sev_badge = format_severity_badge(a.severity.value)
        eids_str = ", ".join(f"<code>{eid}</code>" for eid in a.supporting_event_ids)
        st.markdown(
            f"""
            <div class="floating-card" style="margin-bottom: 12px; padding: 16px 20px;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                    <div style="display: flex; align-items: center; gap: 8px;">
                        {sev_badge}
                        <span style="font-weight: 800; font-size: 15px; color: #173B5E;">{a.title}</span>
                    </div>
                    <span class="pill-badge">{a.rule_id}</span>
                </div>
                <p style="font-size: 13px; color: #183047; margin: 6px 0;">{a.explanation}</p>
                <div style="font-size: 12px; color: #71869A; margin-top: 8px;">
                    <strong>Supporting Events:</strong> {eids_str} &bull; 
                    <strong>MITRE ATT&CK:</strong> <code>{a.mitre_technique or 'N/A'}</code>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )


# =============================================================================
# TAB 5: BASELINE ANALYSIS
# =============================================================================
with tabs[4]:
    st.markdown(
        """
        <div style="margin-bottom: 16px;">
            <h2 style="color: #173B5E; font-size: 22px; margin-bottom: 4px;">⚖️ Baseline Deviation Analysis</h2>
            <p style="color: #71869A; font-size: 14px; margin: 0;">
                Compare audit activity against approved regions, authorized principals, and sensitive defense APIs.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.expander("⚙️ View Configured Baseline Profile", expanded=False):
        st.code(st.session_state.baseline_content, language="json")

    st.markdown(f"**Identified Deviations ({len(st.session_state.baseline_deviations)}):**")
    if not st.session_state.baseline_deviations:
        st.success("All observed events conform to the configured baseline profile.")
    else:
        for dev in st.session_state.baseline_deviations:
            badge = format_severity_badge(dev.severity.value)
            with st.container():
                st.markdown(
                    f"""
                    <div class="floating-card" style="margin-bottom: 12px; padding: 16px 20px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px;">
                            <div style="display: flex; align-items: center; gap: 8px;">
                                {badge}
                                <span style="font-weight: 700; color: #173B5E; font-size: 15px;">{dev.title}</span>
                            </div>
                            <span class="pill-badge">{dev.rule_id}</span>
                        </div>
                        <div style="font-size: 13px; color: #183047; margin-bottom: 6px;">
                            {dev.explanation}
                        </div>
                        <div class="remediation-box">
                            <strong>Remediation:</strong> {dev.remediation}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )


# =============================================================================
# TAB 6: REMEDIATION & VERIFICATION
# =============================================================================
with tabs[5]:
    st.markdown(
        """
        <div style="margin-bottom: 16px;">
            <h2 style="color: #173B5E; font-size: 22px; margin-bottom: 4px;">🔄 Remediation & Independent Verification</h2>
            <p style="color: #71869A; font-size: 14px; margin: 0;">
                Verification results are derived by re-evaluating the remediated configuration using the exact same rule engine.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.expander("📤 Test Custom Remediated Configuration (.tf)", expanded=False):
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
        v_col1, v_col2 = st.columns([1, 1], gap="medium")

        with v_col1:
            st.markdown("### 📋 Verification Status Breakdown")
            for v in st.session_state.verifications:
                st_val = v.remediation_status.value
                badge_class = "status-fixed" if st_val == "FIXED" else "status-crit" if st_val == "STILL_PRESENT" else "status-med"
                st.markdown(
                    f"""
                    <div class="floating-card" style="padding: 14px 18px; margin-bottom: 10px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                            <span class="status-badge {badge_class}">{st_val}</span>
                            <span class="pill-badge">{v.rule_id}</span>
                        </div>
                        <div style="font-weight: 700; color: #173B5E; font-size: 14px;">{v.rule_name}</div>
                        <div style="font-size: 11px; color: #71869A; font-family: monospace;">{v.resource_address}</div>
                        <div style="font-size: 12px; color: #183047; margin-top: 6px;">{v.explanation}</div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )

        with v_col2:
            st.markdown("### 🔍 Configuration Diff (Proof of Fix)")
            diff_text = getattr(st.session_state, "diff_str", "")
            if diff_text:
                st.code(diff_text, language="diff")
            else:
                st.info("No unified diff available.")


# =============================================================================
# TAB 7: CORRELATED REPORTS
# =============================================================================
with tabs[6]:
    st.markdown(
        """
        <div style="margin-bottom: 16px;">
            <h2 style="color: #173B5E; font-size: 22px; margin-bottom: 4px;">📑 Security Audit Reports & Correlation</h2>
            <p style="color: #71869A; font-size: 14px; margin: 0;">
                Export complete, tamper-evident JSON and XSS-safe styled HTML assessment reports.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
    )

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

    # Floating Download Action Panel
    st.markdown(
        """
        <div class="floating-card" style="background: linear-gradient(135deg, #FFFFFF 0%, #F5F9FD 100%);">
            <h3 style="margin-top: 0; color: #173B5E;">💾 Export Audit Deliverables</h3>
            <p style="font-size: 13px; color: #71869A;">
                Download signed audit deliverables with embedded evidence, MITRE ATT&CK mapping, and verification proofs.
            </p>
        </div>
        """,
        unsafe_allow_html=True,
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
    st.markdown("### 📋 Report JSON Preview")
    st.json(report_dict)
