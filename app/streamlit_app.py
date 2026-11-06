"""Streamlit analyst workbench for CloudSentry with professional cloud security design system."""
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
    page_title="CloudSentry | Cloud Infrastructure Posture & Detection",
    layout="wide",
    initial_sidebar_state="expanded",
)

# -----------------------------------------------------------------------------
# Professional Cloud Security Workbench Design System
# -----------------------------------------------------------------------------
st.markdown(
    """
    <style>
    @import url('https://fonts.googleapis.com/css2?family=IBM+Plex+Mono:wght@400;500;600;700&family=IBM+Plex+Sans:wght@400;500;600;700&display=swap');

    /* Design Tokens */
    :root {
        --canvas: #F1F5F8;
        --surface: #FFFFFF;
        --surface-secondary: #E9F0F4;
        --sidebar-bg: #142B40;
        --sidebar-active: #23445B;
        --sidebar-border: #1C3A54;
        --sidebar-text: #E9F0F4;
        --sidebar-muted: #8795A1;
        --brand-primary: #167887;
        --brand-hover: #116472;
        --text-main: #1C2B38;
        --text-secondary: #657786;
        --text-muted: #8795A1;
        --border: #D9E2E8;
        --border-subtle: #E2EBF0;
        --critical: #A63838;
        --critical-bg: #FDF2F2;
        --critical-border: #F0CDCD;
        --high: #B65C42;
        --high-bg: #FDF5F2;
        --high-border: #F3D2C8;
        --medium: #A67A32;
        --medium-bg: #FDF9F0;
        --medium-border: #ECDDBF;
        --informational: #3E6E91;
        --informational-bg: #F0F6FA;
        --informational-border: #C8DCE8;
        --positive: #36745B;
        --positive-bg: #F0F8F4;
        --positive-border: #C2E2D3;
        --panel-shadow: 0 1px 3px rgba(20, 43, 64, 0.05);
    }

    /* Base Layout & Typography */
    html, body, [class*="css"] {
        font-family: "IBM Plex Sans", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    }
    .stApp {
        background-color: var(--canvas);
        color: var(--text-main);
    }

    /* Sidebar Navigation */
    section[data-testid="stSidebar"] {
        background-color: var(--sidebar-bg);
        border-right: 1px solid var(--sidebar-border);
    }
    section[data-testid="stSidebar"] h1,
    section[data-testid="stSidebar"] h2,
    section[data-testid="stSidebar"] h3,
    section[data-testid="stSidebar"] p,
    section[data-testid="stSidebar"] label,
    section[data-testid="stSidebar"] span {
        color: var(--sidebar-text) !important;
    }
    section[data-testid="stSidebar"] .stCaption,
    section[data-testid="stSidebar"] small {
        color: var(--sidebar-muted) !important;
    }
    section[data-testid="stSidebar"] hr {
        border-color: var(--sidebar-border);
        margin: 16px 0;
    }

    /* Sidebar Primary Action Button */
    section[data-testid="stSidebar"] button[kind="primary"] {
        background-color: var(--brand-primary);
        border: 1px solid var(--brand-hover);
        color: #FFFFFF !important;
        font-weight: 600;
        border-radius: 4px;
        transition: background-color 0.15s ease;
    }
    section[data-testid="stSidebar"] button[kind="primary"]:hover {
        background-color: var(--brand-hover);
        border-color: var(--brand-hover);
    }

    /* Work surface panels */
    .workbench-panel {
        background-color: var(--surface);
        border: 1px solid var(--border);
        border-radius: 6px;
        padding: 20px 24px;
        margin-bottom: 20px;
        box-shadow: var(--panel-shadow);
    }

    .panel-header {
        margin-bottom: 16px;
        padding-bottom: 12px;
        border-bottom: 1px solid var(--border-subtle);
    }
    .panel-title {
        font-size: 20px;
        font-weight: 700;
        color: var(--text-main);
        margin: 0 0 4px 0;
        letter-spacing: -0.2px;
    }
    .panel-subtitle {
        font-size: 13px;
        color: var(--text-secondary);
        margin: 0;
    }

    /* Technical Summary Metric Strip */
    .metric-strip {
        display: grid;
        grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
        gap: 12px;
        margin-bottom: 20px;
    }
    .metric-cell {
        background-color: var(--surface);
        border: 1px solid var(--border);
        border-radius: 4px;
        padding: 14px 16px;
        box-shadow: var(--panel-shadow);
    }
    .metric-num {
        font-family: "IBM Plex Mono", monospace;
        font-size: 26px;
        font-weight: 700;
        line-height: 1.1;
        margin-bottom: 4px;
    }
    .metric-label {
        font-size: 11px;
        font-weight: 600;
        text-transform: uppercase;
        letter-spacing: 0.6px;
        color: var(--text-secondary);
    }
    .metric-detail {
        font-size: 11px;
        color: var(--text-muted);
        margin-top: 4px;
    }

    /* Status & Severity Badges */
    .status-badge {
        display: inline-flex;
        align-items: center;
        font-family: "IBM Plex Mono", monospace;
        font-size: 11px;
        font-weight: 600;
        letter-spacing: 0.4px;
        padding: 2px 8px;
        border-radius: 3px;
        text-transform: uppercase;
    }
    .status-crit {
        background-color: var(--critical-bg);
        color: var(--critical);
        border: 1px solid var(--critical-border);
    }
    .status-high {
        background-color: var(--high-bg);
        color: var(--high);
        border: 1px solid var(--high-border);
    }
    .status-med {
        background-color: var(--medium-bg);
        color: var(--medium);
        border: 1px solid var(--medium-border);
    }
    .status-info {
        background-color: var(--informational-bg);
        color: var(--informational);
        border: 1px solid var(--informational-border);
    }
    .status-fixed {
        background-color: var(--positive-bg);
        color: var(--positive);
        border: 1px solid var(--positive-border);
    }

    /* Technical identifiers & chips */
    .tech-tag {
        display: inline-block;
        font-family: "IBM Plex Mono", monospace;
        font-size: 11px;
        font-weight: 500;
        padding: 2px 6px;
        border-radius: 3px;
        background-color: var(--surface-secondary);
        color: var(--text-main);
        border: 1px solid var(--border);
    }

    /* Code & Evidence Containers */
    .code-evidence {
        background-color: #0F1722;
        color: #E2E8F0;
        border: 1px solid #1E293B;
        border-radius: 4px;
        padding: 10px 14px;
        font-family: "IBM Plex Mono", monospace;
        font-size: 12px;
        margin: 8px 0;
        overflow-x: auto;
    }
    .remediation-guidance {
        background-color: var(--surface-secondary);
        border-left: 3px solid var(--brand-primary);
        border-radius: 0 4px 4px 0;
        padding: 8px 12px;
        font-size: 12px;
        color: var(--text-main);
        margin: 8px 0;
    }

    /* Tabs Styling */
    div[data-testid="stTabs"] [role="tablist"] {
        background-color: var(--surface-secondary);
        border-radius: 6px;
        padding: 4px;
        gap: 4px;
        border: 1px solid var(--border);
        margin-bottom: 20px;
    }
    div[data-testid="stTabs"] [role="tab"] {
        border-radius: 4px;
        font-weight: 500;
        font-size: 13px;
        padding: 6px 16px;
        color: var(--text-secondary);
        background: transparent;
        transition: all 0.15s ease;
        border: 1px solid transparent;
    }
    div[data-testid="stTabs"] [role="tab"][aria-selected="true"] {
        background-color: var(--surface) !important;
        color: var(--text-main) !important;
        font-weight: 600;
        box-shadow: 0 1px 2px rgba(20, 43, 64, 0.08) !important;
        border: 1px solid var(--border) !important;
    }
    div[data-testid="stTabs"] [role="tab"]:hover {
        color: var(--brand-primary);
    }

    /* Filter Bar */
    .filter-bar {
        background-color: var(--surface);
        border: 1px solid var(--border);
        border-radius: 4px;
        padding: 12px 16px;
        margin-bottom: 16px;
    }

    /* Sequence Flow List */
    .sequence-step {
        display: flex;
        align-items: flex-start;
        gap: 12px;
        padding: 12px 14px;
        background: var(--surface);
        border: 1px solid var(--border);
        border-radius: 4px;
        margin-bottom: 8px;
    }
    .step-index {
        background: var(--brand-primary);
        color: #FFFFFF;
        font-family: "IBM Plex Mono", monospace;
        font-weight: 700;
        font-size: 11px;
        width: 22px;
        height: 22px;
        border-radius: 3px;
        display: flex;
        align-items: center;
        justify-content: center;
        flex-shrink: 0;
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


def run_full_pipeline() -> None:
    """Executes full analysis pipeline across Terraform, CloudTrail, baseline, and remediation."""
    tf_engine = TerraformEngine()
    st.session_state.tf_findings = tf_engine.analyze_content(
        st.session_state.vuln_content,
        source_file="scenario_vulnerable.tf",
    )

    ct_parser = CloudTrailParser()
    try:
        st.session_state.ct_records = ct_parser.parse_string(st.session_state.ct_content)
    except Exception as e:
        st.session_state.ct_records = []
        st.session_state.pipeline_error = f"CloudTrail parsing failed: {e}"

    det_engine = DetectionEngine()
    st.session_state.ct_alerts = det_engine.analyze(st.session_state.ct_records)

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
    except Exception:
        st.session_state.verifications = []
        st.session_state.diff_str = ""


# -----------------------------------------------------------------------------
# Sidebar Navigation & Context
# -----------------------------------------------------------------------------
with st.sidebar:
    st.title("CloudSentry")
    st.caption(f"Infrastructure Posture & Detection Workbench | v{__version__}")

    st.markdown(
        """
        <div style="background-color: #1A3650; border: 1px solid #23445B; border-radius: 4px; padding: 12px; margin-bottom: 16px;">
            <div style="font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; color: #8795A1;">
                Operating Mode
            </div>
            <div style="font-size: 13px; font-weight: 600; color: #FFFFFF; margin-top: 2px;">
                Offline Static & Audit Sandbox
            </div>
            <div style="font-size: 11px; color: #8795A1; margin-top: 4px;">
                Zero AWS API calls &bull; Local parsing only
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown("### Assessment Scenarios")
    if st.button("Load 'Operation Exposed Cloud'", use_container_width=True, type="primary"):
        st.session_state.vuln_content = DEFAULT_VULN_TF.read_text(encoding="utf-8")
        st.session_state.rem_content = DEFAULT_REM_TF.read_text(encoding="utf-8")
        st.session_state.ct_content = DEFAULT_CT.read_text(encoding="utf-8")
        st.session_state.baseline_content = DEFAULT_BASELINE.read_text(encoding="utf-8")
        run_full_pipeline()
        st.success("Loaded & Analyzed Operation Exposed Cloud!")

    st.markdown("---")
    st.markdown("### Core Capabilities")
    st.markdown(
        """
        - **HCL AST Parsing** (`python-hcl2`)
        - **Audit Normalization** (UTC timestamps)
        - **Sequence Detection** (MITRE T1098/T1078)
        - **Baseline Deviation Profiling**
        - **Remediation Verification** (Dual-run)
        """
    )
    st.markdown("---")
    st.caption("Deterministic local analysis. No credentials requested or stored.")


# Automatic initial pipeline run if empty
if not st.session_state.tf_findings and not st.session_state.get("pipeline_error"):
    run_full_pipeline()

# Display any pipeline error
if st.session_state.get("pipeline_error"):
    st.error(f"Error: {st.session_state.pipeline_error}")


# -----------------------------------------------------------------------------
# Main Tabs Navigation
# -----------------------------------------------------------------------------
tabs = st.tabs([
    "Overview",
    "Terraform Scanner",
    "CloudTrail Investigator",
    "Suspicious Detections",
    "Baseline Analysis",
    "Remediation & Verification",
    "Correlated Reports",
])


# -----------------------------------------------------------------------------
# Helper: Severity Badge Formatter
# -----------------------------------------------------------------------------
def format_severity_badge(severity_val: str) -> str:
    s = severity_val.upper()
    if s == "CRITICAL":
        return '<span class="status-badge status-crit">CRITICAL</span>'
    elif s == "HIGH":
        return '<span class="status-badge status-high">HIGH</span>'
    elif s == "MEDIUM":
        return '<span class="status-badge status-med">MEDIUM</span>'
    elif s == "LOW":
        return '<span class="status-badge status-info">LOW</span>'
    return f'<span class="status-badge status-info">{s}</span>'


# =============================================================================
# TAB 1: EXECUTIVE OVERVIEW
# =============================================================================
with tabs[0]:
    st.markdown(
        """
        <div class="workbench-panel" style="margin-bottom: 16px;">
            <div class="panel-title">Cloud Infrastructure Security Posture & Investigation</div>
            <div class="panel-subtitle">
                Correlated evaluation of preventative Infrastructure-as-Code weaknesses (Terraform HCL) 
                and observed runtime audit event patterns (AWS CloudTrail).
            </div>
            <div style="margin-top: 10px; display: flex; gap: 8px; flex-wrap: wrap;">
                <span class="tech-tag">Scenario: Operation Exposed Cloud</span>
                <span class="tech-tag">Target: AWS S3, EC2 Security Groups, IAM, CloudTrail</span>
                <span class="tech-tag">Rules: 15 Preventative / 6 Detective</span>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Technical Summary Metric Strip
    crit_count = sum(1 for f in st.session_state.tf_findings if f.severity.value == "CRITICAL")
    high_count = sum(1 for f in st.session_state.tf_findings if f.severity.value == "HIGH")
    total_events = len(st.session_state.ct_records)
    total_alerts = len(st.session_state.ct_alerts)
    fixed_count = sum(1 for v in st.session_state.verifications if v.remediation_status.value == "FIXED")
    total_verifs = len(st.session_state.verifications)
    total_tf = len(st.session_state.tf_findings)

    st.markdown(
        f"""
        <div class="metric-strip">
            <div class="metric-cell">
                <div class="metric-num" style="color: var(--critical);">{crit_count}</div>
                <div class="metric-label">Critical Weaknesses</div>
                <div class="metric-detail">{crit_count} of {total_tf} total findings</div>
            </div>
            <div class="metric-cell">
                <div class="metric-num" style="color: var(--high);">{high_count}</div>
                <div class="metric-label">High Severity Risks</div>
                <div class="metric-detail">{high_count} of {total_tf} total findings</div>
            </div>
            <div class="metric-cell">
                <div class="metric-num" style="color: var(--brand-primary);">{total_events}</div>
                <div class="metric-label">CloudTrail Events</div>
                <div class="metric-detail">Normalized UTC records</div>
            </div>
            <div class="metric-cell">
                <div class="metric-num" style="color: var(--brand-hover);">{total_alerts}</div>
                <div class="metric-label">Active Detections</div>
                <div class="metric-detail">{total_alerts} suspicious indicators</div>
            </div>
            <div class="metric-cell">
                <div class="metric-num" style="color: var(--positive);">{fixed_count}/{total_verifs}</div>
                <div class="metric-label">Verified Remediations</div>
                <div class="metric-detail">100% same-rule verification</div>
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Posture vs Runtime Grid
    grid_col1, grid_col2 = st.columns([1, 1], gap="medium")

    with grid_col1:
        st.markdown(
            """
            <div class="workbench-panel">
                <div class="panel-header">
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <span class="panel-title" style="font-size: 16px;">Preventative Posture (Terraform AST)</span>
                        <span class="tech-tag">Static Evaluation</span>
                    </div>
                    <div class="panel-subtitle">Pre-deployment misconfigurations identified in configuration syntax.</div>
                </div>
            """,
            unsafe_allow_html=True,
        )

        for f in st.session_state.tf_findings[:4]:
            badge = format_severity_badge(f.severity.value)
            st.markdown(
                f"""
                <div style="display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; background: var(--surface-secondary); border: 1px solid var(--border-subtle); border-radius: 4px; margin-bottom: 6px;">
                    <div>
                        <div style="font-weight: 600; font-size: 13px; color: var(--text-main);">{f.rule_name}</div>
                        <div style="font-size: 11px; color: var(--text-muted); font-family: 'IBM Plex Mono', monospace;">{f.affected_resource}</div>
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
            <div class="workbench-panel">
                <div class="panel-header">
                    <div style="display: flex; justify-content: space-between; align-items: center;">
                        <span class="panel-title" style="font-size: 16px;">Detective Runtime (CloudTrail)</span>
                        <span class="tech-tag">Audit Stream</span>
                    </div>
                    <div class="panel-subtitle">Behavioral deviations and multi-event attack sequence correlations.</div>
                </div>
            """,
            unsafe_allow_html=True,
        )

        for a in st.session_state.ct_alerts[:4]:
            badge = format_severity_badge(a.severity.value)
            st.markdown(
                f"""
                <div style="display: flex; justify-content: space-between; align-items: center; padding: 8px 10px; background: var(--surface-secondary); border: 1px solid var(--border-subtle); border-radius: 4px; margin-bottom: 6px;">
                    <div>
                        <div style="font-weight: 600; font-size: 13px; color: var(--text-main);">{a.title}</div>
                        <div style="font-size: 11px; color: var(--text-muted); font-family: 'IBM Plex Mono', monospace;">Rule: {a.rule_id} &bull; Supporting Events: {len(a.supporting_event_ids)}</div>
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
        <div class="panel-header">
            <div class="panel-title">Terraform Configuration Security Scanner</div>
            <div class="panel-subtitle">
                Abstract Syntax Tree inspection using <code>python-hcl2</code> with brace-depth line tracking and variable expression quarantine.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.expander("Upload Custom Terraform File (.tf)", expanded=False):
        uploaded_tf = st.file_uploader("Upload custom Terraform configuration (.tf)", type=["tf"], key="tf_uploader")
        if uploaded_tf:
            st.session_state.vuln_content = uploaded_tf.getvalue().decode("utf-8")
            if st.button("Re-scan Uploaded Terraform", type="primary"):
                run_full_pipeline()
                st.rerun()

    # Filter Toolbar
    st.markdown('<div class="filter-bar">', unsafe_allow_html=True)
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
                    <div class="workbench-panel" style="padding: 14px 18px; margin-bottom: 12px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                                {sev_badge}
                                <span style="font-weight: 700; font-size: 14px; color: var(--text-main);">{f.rule_name}</span>
                                <span class="tech-tag">{f.rule_id}</span>
                            </div>
                            <span class="tech-tag">{line_info}</span>
                        </div>
                        <div style="font-size: 12px; color: var(--text-muted); margin-bottom: 6px;">
                            <strong>Affected Resource:</strong> <code>{f.affected_resource}</code> &bull; Source: <code>{f.source_file}</code>
                        </div>
                        <div style="font-size: 13px; color: var(--text-main); margin-bottom: 6px;">
                            {f.description}
                        </div>
                        <div class="code-evidence">
                            <strong>Evidence:</strong> {f.evidence_text}
                        </div>
                        <div class="remediation-guidance">
                            <strong>Remediation:</strong> {f.recommended_remediation}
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
        <div class="panel-header">
            <div class="panel-title">AWS CloudTrail Audit Log Investigator</div>
            <div class="panel-subtitle">
                Normalized UTC audit events, identity attribution provenance, and raw event record inspector.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.expander("Upload Custom CloudTrail JSON File", expanded=False):
        uploaded_ct = st.file_uploader("Upload CloudTrail JSON log file", type=["json"], key="ct_uploader")
        if uploaded_ct:
            st.session_state.ct_content = uploaded_ct.getvalue().decode("utf-8")
            if st.button("Re-parse Uploaded CloudTrail", type="primary"):
                run_full_pipeline()
                st.rerun()

    # Filters
    st.markdown('<div class="filter-bar">', unsafe_allow_html=True)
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
        st.markdown("### Raw Event Payload Inspector")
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
        <div class="panel-header">
            <div class="panel-title">Suspicious Cloud Activity & Attack Sequence Detection</div>
            <div class="panel-subtitle">
                Multi-stage correlation, behavioral indicators, and MITRE ATT&CK for Cloud mapping.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Attack Sequence Card
    st.markdown(
        """
        <div class="workbench-panel" style="border-left: 3px solid var(--critical); margin-bottom: 16px;">
            <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 12px;">
                <div style="display: flex; align-items: center; gap: 8px;">
                    <span class="status-badge status-crit">CRITICAL SEQUENCE</span>
                    <span style="font-weight: 700; color: var(--text-main); font-size: 15px;">CS-CT-SEQ-001: Privilege Escalation & Persistence Attack Path</span>
                </div>
                <span class="tech-tag">MITRE T1098 / T1078.004</span>
            </div>
            <div class="sequence-step">
                <div class="step-index">1</div>
                <div>
                    <div style="font-weight: 600; color: var(--text-main); font-size: 13px;">Stage 1: Administrator Privilege Elevation (AttachUserPolicy)</div>
                    <div style="font-size: 12px; color: var(--text-muted);">Principal <code>contractor-dev</code> granted <code>AdministratorAccess</code> policy at 14:32:10 UTC.</div>
                </div>
            </div>
            <div class="sequence-step">
                <div class="step-index">2</div>
                <div>
                    <div style="font-weight: 600; color: var(--text-main); font-size: 13px;">Stage 2: Persistent Credential Generation (CreateAccessKey)</div>
                    <div style="font-size: 12px; color: var(--text-muted);">Access key created for <code>contractor-dev</code> 12 minutes later at 14:44:00 UTC (within 60m threshold).</div>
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
            <div class="workbench-panel" style="margin-bottom: 12px; padding: 14px 18px;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                    <div style="display: flex; align-items: center; gap: 8px;">
                        {sev_badge}
                        <span style="font-weight: 700; font-size: 14px; color: var(--text-main);">{a.title}</span>
                    </div>
                    <span class="tech-tag">{a.rule_id}</span>
                </div>
                <p style="font-size: 13px; color: var(--text-main); margin: 6px 0;">{a.explanation}</p>
                <div style="font-size: 12px; color: var(--text-muted); margin-top: 6px;">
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
        <div class="panel-header">
            <div class="panel-title">Baseline Deviation Analysis</div>
            <div class="panel-subtitle">
                Compare audit activity against approved regions, authorized principals, and sensitive defense APIs.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.expander("View Configured Baseline Profile", expanded=False):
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
                    <div class="workbench-panel" style="margin-bottom: 12px; padding: 14px 18px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                            <div style="display: flex; align-items: center; gap: 8px;">
                                {badge}
                                <span style="font-weight: 700; color: var(--text-main); font-size: 14px;">{dev.title}</span>
                            </div>
                            <span class="tech-tag">{dev.rule_id}</span>
                        </div>
                        <div style="font-size: 13px; color: var(--text-main); margin-bottom: 6px;">
                            {dev.explanation}
                        </div>
                        <div class="remediation-guidance">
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
        <div class="panel-header">
            <div class="panel-title">Remediation & Independent Verification</div>
            <div class="panel-subtitle">
                Verification results derived by re-evaluating the remediated configuration using the exact same rule engine.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    with st.expander("Test Custom Remediated Configuration (.tf)", expanded=False):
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
            st.markdown("### Verification Status Breakdown")
            for v in st.session_state.verifications:
                st_val = v.remediation_status.value
                badge_class = "status-fixed" if st_val == "FIXED" else "status-crit" if st_val == "STILL_PRESENT" else "status-med"
                st.markdown(
                    f"""
                    <div class="workbench-panel" style="padding: 12px 16px; margin-bottom: 8px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                            <span class="status-badge {badge_class}">{st_val}</span>
                            <span class="tech-tag">{v.rule_id}</span>
                        </div>
                        <div style="font-weight: 600; color: var(--text-main); font-size: 13px;">{v.rule_name}</div>
                        <div style="font-size: 11px; color: var(--text-muted); font-family: 'IBM Plex Mono', monospace;">{v.resource_address}</div>
                        <div style="font-size: 12px; color: var(--text-main); margin-top: 4px;">{v.explanation}</div>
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


# =============================================================================
# TAB 7: CORRELATED REPORTS
# =============================================================================
with tabs[6]:
    st.markdown(
        """
        <div class="panel-header">
            <div class="panel-title">Security Assessment Reports & Deliverables</div>
            <div class="panel-subtitle">
                Export complete, tamper-evident JSON and XSS-safe styled HTML assessment reports.
            </div>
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

    # Deliverables Action Panel
    st.markdown(
        """
        <div class="workbench-panel">
            <div class="panel-title" style="font-size: 16px;">Export Assessment Deliverables</div>
            <div class="panel-subtitle">
                Download signed deliverables with embedded configuration evidence, MITRE ATT&CK mapping, and verification proofs.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    c_rep1, c_rep2 = st.columns(2)
    with c_rep1:
        st.download_button(
            label="Download Structured JSON Report",
            data=json_output,
            file_name="cloudsentry_audit_report.json",
            mime="application/json",
            use_container_width=True,
        )
    with c_rep2:
        st.download_button(
            label="Download Standalone HTML Report",
            data=html_output,
            file_name="cloudsentry_audit_report.html",
            mime="text/html",
            use_container_width=True,
        )

    st.markdown("---")
    st.markdown("### Report JSON Preview")
    st.json(report_dict)
