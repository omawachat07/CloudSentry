"""Streamlit analyst workbench for CloudSentry with professional cloud security design system."""

from __future__ import annotations

import base64
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

# Ensure repository root is on sys.path for environments where the app
# is launched as `streamlit run app/streamlit_app.py` (e.g. Streamlit Cloud)
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import streamlit as st
from PIL import Image

from cloudsentry.cloudtrail.parser import CloudTrailParser
from cloudsentry.core.archive import safe_extract_zip
from cloudsentry.core.models import BaselineProfile, is_user_scan
from cloudsentry.core.upload_security import (
    UploadSecurityError,
    session_temp_dir,
    validate_uploaded_file,
)
from cloudsentry.correlation.correlator import FindingCorrelator
from cloudsentry.db.manager import DatabaseManager, get_db
from cloudsentry.detection.baseline import BaselineAnalyzer
from cloudsentry.detection.engine import DetectionEngine
from cloudsentry.remediation.verifier import RemediationVerifier
from cloudsentry.reporting.csv_reporter import CSVReporter
from cloudsentry.reporting.html_reporter import HTMLReporter
from cloudsentry.reporting.json_reporter import JSONReporter
from cloudsentry.reporting.multi_reporter import MultiReporter
from cloudsentry.rules_catalog import RuleCatalog
from cloudsentry.terraform.engine import TerraformEngine
from cloudsentry.version import __version__

# -----------------------------------------------------------------------------
# Brand Assets & Paths
# -----------------------------------------------------------------------------
BRAND_DIR = REPO_ROOT / "assets" / "brand"
FAVICON_PATH = BRAND_DIR / "favicon.png"
LOGO_PNG_PATH = BRAND_DIR / "cloudsentry_logo.png"
ICON_SVG_PATH = BRAND_DIR / "cloudsentry_icon.svg"
TOKENS_CSS_PATH = BRAND_DIR / "tokens.css"
TOKENS_CSS = (
    TOKENS_CSS_PATH.read_text(encoding="utf-8") if TOKENS_CSS_PATH.exists() else ""
)


def get_icon_svg_base64() -> str:
    """Returns base64 data string of the local brand icon SVG for zero-network embedding."""
    if ICON_SVG_PATH.exists():
        return base64.b64encode(ICON_SVG_PATH.read_bytes()).decode("utf-8")
    return ""


# -----------------------------------------------------------------------------
# Page Configuration
# -----------------------------------------------------------------------------
st.set_page_config(
    page_title="CloudSentry | Cloud Security Assessment & Investigation",
    page_icon=Image.open(FAVICON_PATH) if FAVICON_PATH.exists() else "🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# -----------------------------------------------------------------------------
# Professional Cloud Security Workbench Design System
# -----------------------------------------------------------------------------
st.markdown(
    f"""
    <style>
    {TOKENS_CSS}

    /* Base Layout & Typography (Inter + Monospace) */
    html, body, [class*="css"], .stApp {{
        font-family: "Inter", system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif !important;
        background-color: var(--cs-canvas) !important;
        color: var(--cs-text) !important;
    }}

    code, pre, .code-evidence, .tech-tag, .metric-num, .status-badge {{
        font-family: "SFMono-Regular", Menlo, Monaco, Consolas, "Liberation Mono", monospace !important;
    }}

    /* Keyboard Focus States (WCAG 2.2 AA / Floating UI) */
    *:focus-visible {{
        outline: 2px solid var(--cs-focus) !important;
        outline-offset: 2px !important;
    }}
    button:focus-visible, input:focus-visible, select:focus-visible, [tabindex]:focus-visible {{
        outline: 2px solid var(--cs-focus) !important;
        outline-offset: 2px !important;
    }}

    /* Sidebar Navigation Container */
    section[data-testid="stSidebar"] {{
        background-color: var(--cs-surface) !important;
        border-right: 1px solid var(--cs-border) !important;
    }}
    section[data-testid="stSidebar"] h1,
    section[data-testid="stSidebar"] h2,
    section[data-testid="stSidebar"] h3 {{
        color: var(--cs-text-strong) !important;
    }}
    section[data-testid="stSidebar"] h1 {{
        font-size: 18px !important;
        font-weight: 700 !important;
        margin: 2px 0 !important;
        letter-spacing: -0.3px !important;
    }}
    section[data-testid="stSidebar"] p,
    section[data-testid="stSidebar"] label,
    section[data-testid="stSidebar"] span,
    section[data-testid="stSidebar"] li {{
        color: var(--cs-text) !important;
    }}
    section[data-testid="stSidebar"] strong,
    section[data-testid="stSidebar"] b {{
        color: var(--cs-text-strong) !important;
    }}
    section[data-testid="stSidebar"] .stCaption,
    section[data-testid="stSidebar"] small {{
        color: var(--cs-text-muted) !important;
    }}
    section[data-testid="stSidebar"] hr {{
        border-color: var(--cs-border) !important;
        margin: 16px 0 !important;
    }}

    /* Sidebar Controls & Inputs */
    section[data-testid="stSidebar"] div[data-baseweb="select"] > div,
    section[data-testid="stSidebar"] div[data-baseweb="input"] > div {{
        background-color: var(--cs-surface-input) !important;
        border: 1px solid var(--cs-border) !important;
        border-radius: var(--cs-radius-sm) !important;
        color: var(--cs-text-strong) !important;
    }}
    section[data-testid="stSidebar"] div[data-baseweb="select"] span,
    section[data-testid="stSidebar"] div[data-baseweb="input"] input {{
        color: var(--cs-text-strong) !important;
    }}
    section[data-testid="stSidebar"] .stExpander {{
        border: 1px solid var(--cs-border) !important;
        background-color: var(--cs-surface-raised) !important;
        border-radius: var(--cs-radius-md) !important;
    }}
    section[data-testid="stSidebar"] .stExpander summary {{
        color: var(--cs-text-strong) !important;
    }}
    section[data-testid="stSidebar"] .stExpander summary svg {{
        fill: var(--cs-text-strong) !important;
    }}

    /* Primary Action Buttons (Electric Mint Background with Dark Text) */
    button[kind="primary"],
    .stButton > button[kind="primary"],
    section[data-testid="stSidebar"] button[kind="primary"] {{
        background-color: var(--cs-accent) !important;
        border: 1px solid var(--cs-accent-hover) !important;
        color: var(--cs-accent-text) !important;
        font-weight: 600 !important;
        border-radius: var(--cs-radius-sm) !important;
        transition: background-color 0.15s ease, box-shadow 0.15s ease !important;
    }}
    button[kind="primary"]:hover,
    .stButton > button[kind="primary"]:hover,
    section[data-testid="stSidebar"] button[kind="primary"]:hover {{
        background-color: var(--cs-accent-hover) !important;
        border-color: var(--cs-accent-hover) !important;
        color: var(--cs-accent-text) !important;
        box-shadow: 0 0 10px rgba(0, 217, 146, 0.25) !important;
    }}

    /* Secondary Buttons */
    button[kind="secondary"],
    .stButton > button:not([kind="primary"]) {{
        background-color: var(--cs-surface-raised) !important;
        border: 1px solid var(--cs-border) !important;
        color: var(--cs-text) !important;
        font-weight: 500 !important;
        border-radius: var(--cs-radius-sm) !important;
        transition: all 0.15s ease !important;
    }}
    button[kind="secondary"]:hover,
    .stButton > button:not([kind="primary"]):hover {{
        background-color: #2A2A2A !important;
        border-color: var(--cs-border-soft) !important;
        color: var(--cs-text-strong) !important;
    }}

    /* Download Buttons */
    .stDownloadButton > button {{
        background-color: var(--cs-surface-raised) !important;
        border: 1px solid var(--cs-border) !important;
        color: var(--cs-text-strong) !important;
        font-weight: 600 !important;
        border-radius: var(--cs-radius-sm) !important;
        transition: all 0.15s ease !important;
    }}
    .stDownloadButton > button:hover {{
        border-color: var(--cs-accent) !important;
        color: var(--cs-accent) !important;
        background-color: rgba(0, 217, 146, 0.08) !important;
    }}

    /* Work surface panels */
    .workbench-panel {{
        background-color: var(--cs-surface) !important;
        border: 1px solid var(--cs-border) !important;
        border-radius: var(--cs-radius-md) !important;
        padding: 20px 24px !important;
        margin-bottom: 20px !important;
        box-shadow: var(--cs-shadow-sm) !important;
    }}

    .panel-header {{
        margin-bottom: 16px !important;
        padding-bottom: 12px !important;
        border-bottom: 1px solid var(--cs-border-soft) !important;
    }}
    .panel-title {{
        font-size: 20px !important;
        font-weight: 700 !important;
        color: var(--cs-text-strong) !important;
        margin: 0 0 4px 0 !important;
        letter-spacing: -0.2px !important;
    }}
    .panel-subtitle {{
        font-size: 13px !important;
        color: var(--cs-text-secondary) !important;
        margin: 0 !important;
    }}

    /* Technical Summary Metric Strip */
    .metric-strip {{
        display: grid !important;
        grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)) !important;
        gap: 12px !important;
        margin-bottom: 20px !important;
    }}
    .metric-cell {{
        background-color: var(--cs-surface) !important;
        border: 1px solid var(--cs-border) !important;
        border-radius: var(--cs-radius-sm) !important;
        padding: 14px 16px !important;
        box-shadow: var(--cs-shadow-sm) !important;
        transition: border-color 0.15s ease !important;
    }}
    .metric-cell:hover {{
        border-color: var(--cs-border-soft) !important;
    }}
    .metric-num {{
        font-family: "SFMono-Regular", Menlo, Monaco, Consolas, monospace !important;
        font-size: 26px !important;
        font-weight: 700 !important;
        line-height: 1.1 !important;
        margin-bottom: 4px !important;
    }}
    .metric-label {{
        font-size: 11px !important;
        font-weight: 600 !important;
        text-transform: uppercase !important;
        letter-spacing: 0.6px !important;
        color: var(--cs-text-secondary) !important;
    }}
    .metric-detail {{
        font-size: 11px !important;
        color: var(--cs-text-muted) !important;
        margin-top: 4px !important;
    }}

    /* Status & Severity Badges (Dual-Encoded) */
    .status-badge {{
        display: inline-flex !important;
        align-items: center !important;
        font-family: "SFMono-Regular", Menlo, Monaco, Consolas, monospace !important;
        font-size: 11px !important;
        font-weight: 600 !important;
        letter-spacing: 0.4px !important;
        padding: 2px 8px !important;
        border-radius: var(--cs-radius-sm) !important;
        text-transform: uppercase !important;
    }}
    .status-crit {{
        background-color: var(--cs-crit-bg) !important;
        color: var(--cs-crit-text) !important;
        border: 1px solid var(--cs-crit-border) !important;
    }}
    .status-high {{
        background-color: var(--cs-high-bg) !important;
        color: var(--cs-high-text) !important;
        border: 1px solid var(--cs-high-border) !important;
    }}
    .status-med {{
        background-color: var(--cs-med-bg) !important;
        color: var(--cs-med-text) !important;
        border: 1px solid var(--cs-med-border) !important;
    }}
    .status-low {{
        background-color: var(--cs-low-bg) !important;
        color: var(--cs-low-text) !important;
        border: 1px solid var(--cs-low-border) !important;
    }}
    .status-info {{
        background-color: var(--cs-info-bg) !important;
        color: var(--cs-info-text) !important;
        border: 1px solid var(--cs-info-border) !important;
    }}
    .status-fixed {{
        background-color: var(--cs-fixed-bg) !important;
        color: var(--cs-fixed-text) !important;
        border: 1px solid var(--cs-fixed-border) !important;
    }}
    .status-accepted {{
        background-color: var(--cs-accepted-bg) !important;
        color: var(--cs-accepted-text) !important;
        border: 1px solid var(--cs-accepted-border) !important;
    }}
    .status-reopened {{
        background-color: var(--cs-reopened-bg) !important;
        color: var(--cs-reopened-text) !important;
        border: 1px solid var(--cs-reopened-border) !important;
    }}

    /* Technical identifiers & chips */
    .tech-tag {{
        display: inline-block !important;
        font-family: "SFMono-Regular", Menlo, Monaco, Consolas, monospace !important;
        font-size: 11px !important;
        font-weight: 500 !important;
        padding: 2px 8px !important;
        border-radius: var(--cs-radius-sm) !important;
        background-color: var(--cs-surface-raised) !important;
        color: var(--cs-text) !important;
        border: 1px solid var(--cs-border) !important;
    }}

    /* Code & Evidence Containers */
    .code-evidence {{
        background-color: var(--cs-surface-code) !important;
        color: #E2E8F0 !important;
        border: 1px solid var(--cs-border-soft) !important;
        border-radius: var(--cs-radius-sm) !important;
        padding: 12px 14px !important;
        font-family: "SFMono-Regular", Menlo, Monaco, Consolas, monospace !important;
        font-size: 12px !important;
        margin: 8px 0 !important;
        overflow-x: auto !important;
        line-height: 1.5 !important;
    }}
    .remediation-guidance {{
        background-color: var(--cs-surface-raised) !important;
        border-left: 3px solid var(--cs-accent) !important;
        border-radius: 0 var(--cs-radius-sm) var(--cs-radius-sm) 0 !important;
        padding: 10px 14px !important;
        font-size: 13px !important;
        color: var(--cs-text) !important;
        margin: 8px 0 !important;
        line-height: 1.4 !important;
    }}

    /* Tabs Styling - Responsive Wrapping & Non-Clipping */
    div[data-testid="stTabs"] [role="tablist"] {{
        display: flex !important;
        flex-wrap: wrap !important;
        gap: 6px !important;
        background-color: var(--cs-surface) !important;
        border-radius: var(--cs-radius-md) !important;
        padding: 6px !important;
        border: 1px solid var(--cs-border) !important;
        margin-bottom: 20px !important;
    }}
    div[data-testid="stTabs"] [role="tab"] {{
        border-radius: var(--cs-radius-sm) !important;
        font-weight: 500 !important;
        font-size: 13px !important;
        padding: 6px 14px !important;
        color: var(--cs-text-secondary) !important;
        background: transparent !important;
        transition: all 0.15s ease !important;
        border: 1px solid transparent !important;
        white-space: nowrap !important;
    }}
    div[data-testid="stTabs"] [role="tab"]:hover {{
        color: var(--cs-text-strong) !important;
        background-color: rgba(0, 217, 146, 0.08) !important;
    }}
    div[data-testid="stTabs"] [role="tab"][aria-selected="true"] {{
        background-color: var(--cs-surface-raised) !important;
        color: var(--cs-text-strong) !important;
        font-weight: 600 !important;
        border: 1px solid var(--cs-border) !important;
        box-shadow: 0 1px 2px rgba(0, 0, 0, 0.3) !important;
        border-bottom: 2px solid var(--cs-accent) !important;
    }}

    /* Filter Bar */
    .filter-bar {{
        background-color: var(--cs-surface) !important;
        border: 1px solid var(--cs-border) !important;
        border-radius: var(--cs-radius-sm) !important;
        padding: 12px 16px !important;
        margin-bottom: 16px !important;
    }}

    /* Sequence Flow List */
    .sequence-step {{
        display: flex !important;
        align-items: flex-start !important;
        gap: 12px !important;
        padding: 12px 14px !important;
        background: var(--cs-surface-raised) !important;
        border: 1px solid var(--cs-border) !important;
        border-radius: var(--cs-radius-sm) !important;
        margin-bottom: 8px !important;
    }}
    .step-index {{
        background: var(--cs-accent) !important;
        color: var(--cs-accent-text) !important;
        font-family: "SFMono-Regular", Menlo, Monaco, Consolas, monospace !important;
        font-weight: 700 !important;
        font-size: 11px !important;
        width: 22px !important;
        height: 22px !important;
        border-radius: var(--cs-radius-sm) !important;
        display: flex !important;
        align-items: center !important;
        justify-content: center !important;
        flex-shrink: 0 !important;
    }}

    /* Native inputs & selectboxes in main area */
    div[data-baseweb="select"] > div,
    div[data-baseweb="input"] > div {{
        background-color: var(--cs-surface-input) !important;
        border: 1px solid var(--cs-border) !important;
        color: var(--cs-text-strong) !important;
        border-radius: var(--cs-radius-sm) !important;
    }}
    div[data-baseweb="select"] span,
    div[data-baseweb="input"] input {{
        color: var(--cs-text-strong) !important;
    }}

    /* Expander in main area */
    .stExpander {{
        background-color: var(--cs-surface) !important;
        border: 1px solid var(--cs-border) !important;
        border-radius: var(--cs-radius-md) !important;
    }}
    .stExpander summary {{
        color: var(--cs-text-strong) !important;
    }}

    /* Native dataframes */
    div[data-testid="stDataFrame"], .stDataFrame {{
        border: 1px solid var(--cs-border) !important;
        border-radius: var(--cs-radius-md) !important;
        background-color: var(--cs-surface) !important;
    }}

    /* Custom scrollbars */
    ::-webkit-scrollbar {{
        width: 8px;
        height: 8px;
    }}
    ::-webkit-scrollbar-track {{
        background: var(--cs-canvas);
    }}
    ::-webkit-scrollbar-thumb {{
        background: var(--cs-border);
        border-radius: 4px;
    }}
    ::-webkit-scrollbar-thumb:hover {{
        background: var(--cs-border-soft);
    }}
    </style>
    """,
    unsafe_allow_html=True,
)

# -----------------------------------------------------------------------------
# Deployment Mode & Database Initialization
# -----------------------------------------------------------------------------
DEPLOYMENT_MODE_ENV = os.environ.get(
    "CLOUDSENTRY_DEPLOYMENT_MODE",
    os.environ.get("CLOUDSENTRY_MODE", "LOCAL"),
).upper()

# Deployment mode is strictly controlled by server-side configuration
server_mode = (
    "HOSTED_PUBLIC"
    if DEPLOYMENT_MODE_ENV in ("HOSTED", "HOSTED_PUBLIC", "PUBLIC")
    else "LOCAL"
)
st.session_state.deployment_mode = server_mode
is_hosted = st.session_state.deployment_mode == "HOSTED_PUBLIC"

if is_hosted:
    # Ephemeral in-memory database per session
    if "session_db" not in st.session_state:
        s_db = DatabaseManager(":memory:")
        s_db.create_workspace(
            "Session Assessment", "Ephemeral session workspace", "Session"
        )
        st.session_state.session_db = s_db
    db = st.session_state.session_db
    workspaces = db.list_workspaces()
    st.session_state.active_workspace_id = workspaces[0]["id"]
    active_ws = workspaces[0]
else:
    # Local desktop mode with persistent SQLite database
    db = get_db()
    workspaces = db.list_workspaces()
    if not workspaces:
        db.create_workspace(
            "Default Workspace", "Local assessment workspace", "Assessment"
        )
        workspaces = db.list_workspaces()
    if "active_workspace_id" not in st.session_state or not any(
        w["id"] == st.session_state.active_workspace_id for w in workspaces
    ):
        st.session_state.active_workspace_id = workspaces[0]["id"]
    active_ws = db.get_workspace(st.session_state.active_workspace_id) or workspaces[0]
    st.session_state.active_workspace_id = active_ws["id"]

# Rule catalog counts
rule_catalog = RuleCatalog()
total_preventative = len(rule_catalog.get_preventative_rules())
total_detective = len(rule_catalog.get_detective_rules())
total_rules = len(rule_catalog.get_all_rules())

# -----------------------------------------------------------------------------
# Session State Initialization
# -----------------------------------------------------------------------------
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
if "is_synthetic_demo" not in st.session_state:
    st.session_state.is_synthetic_demo = False
if "vuln_content" not in st.session_state:
    st.session_state.vuln_content = ""
if "rem_content" not in st.session_state:
    st.session_state.rem_content = ""
if "ct_content" not in st.session_state:
    st.session_state.ct_content = ""
if "baseline_content" not in st.session_state:
    st.session_state.baseline_content = ""
if "assessment_source" not in st.session_state:
    st.session_state.assessment_source = None
if "assessment_timestamp" not in st.session_state:
    st.session_state.assessment_timestamp = None
if "pipeline_error" not in st.session_state:
    st.session_state.pipeline_error = None
if "diff_str" not in st.session_state:
    st.session_state.diff_str = ""
if "last_uploaded_tf_name" not in st.session_state:
    st.session_state.last_uploaded_tf_name = None
if "last_uploaded_ct_name" not in st.session_state:
    st.session_state.last_uploaded_ct_name = None


def reset_to_blank() -> None:
    """Resets workbench session state to a clean, empty assessment."""
    st.session_state.is_synthetic_demo = False
    st.session_state.vuln_content = ""
    st.session_state.rem_content = ""
    st.session_state.ct_content = ""
    st.session_state.baseline_content = ""
    st.session_state.tf_findings = []
    st.session_state.ct_records = []
    st.session_state.ct_alerts = []
    st.session_state.baseline_deviations = []
    st.session_state.verifications = []
    st.session_state.diff_str = ""
    st.session_state.assessment_source = None
    st.session_state.assessment_timestamp = None
    st.session_state.pipeline_error = None
    st.session_state.last_uploaded_tf_name = None
    st.session_state.last_uploaded_ct_name = None


def run_full_pipeline() -> None:
    """Executes full analysis pipeline across Terraform, CloudTrail, baseline, and remediation."""
    tf_engine = TerraformEngine()
    if st.session_state.vuln_content:
        st.session_state.tf_findings = tf_engine.analyze_content(
            st.session_state.vuln_content,
            source_file=(st.session_state.assessment_source or "user_uploaded.tf"),
        )
    else:
        st.session_state.tf_findings = []

    ct_parser = CloudTrailParser()
    if st.session_state.ct_content:
        try:
            records = ct_parser.parse_string(st.session_state.ct_content)
            st.session_state.ct_records = ct_parser.sort_chronologically(records)
            st.session_state.pipeline_error = None
        except Exception as e:
            st.session_state.ct_records = []
            st.session_state.pipeline_error = f"CloudTrail parsing failed: {e}"
    else:
        st.session_state.ct_records = []

    det_engine = DetectionEngine()
    st.session_state.ct_alerts = (
        det_engine.analyze(st.session_state.ct_records)
        if st.session_state.ct_records
        else []
    )

    try:
        if st.session_state.baseline_content and st.session_state.ct_records:
            base_data = json.loads(st.session_state.baseline_content)
            b_profile = BaselineProfile(**base_data)
            b_analyzer = BaselineAnalyzer(b_profile)
            st.session_state.baseline_deviations = b_analyzer.analyze(
                st.session_state.ct_records
            )
        else:
            st.session_state.baseline_deviations = []
    except Exception:
        st.session_state.baseline_deviations = []

    try:
        if st.session_state.vuln_content and st.session_state.rem_content:
            verifier = RemediationVerifier(tf_engine)
            verifs, _, diff_str = verifier.verify_configurations(
                original_content=st.session_state.vuln_content,
                remediated_content=st.session_state.rem_content,
                original_file_name="original.tf",
                remediated_file_name="remediated.tf",
            )
            st.session_state.verifications = verifs
            st.session_state.diff_str = diff_str
        else:
            st.session_state.verifications = []
            st.session_state.diff_str = ""
    except Exception:
        st.session_state.verifications = []
        st.session_state.diff_str = ""

    if not st.session_state.assessment_timestamp:
        st.session_state.assessment_timestamp = datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )


# -----------------------------------------------------------------------------
# Sidebar Navigation & Operating Mode Controls
# -----------------------------------------------------------------------------
with st.sidebar:
    if LOGO_PNG_PATH.exists():
        st.image(str(LOGO_PNG_PATH), use_container_width=True)

    # Operating Mode Indicator Card
    if is_hosted:
        st.markdown(
            """
            <div style="background-color: var(--cs-surface-raised); border: 1px solid var(--cs-border); border-radius: var(--cs-radius-sm); padding: 10px 12px; margin-bottom: 12px;">
                <div style="display: flex; align-items: center; justify-content: space-between;">
                    <span style="font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; color: var(--cs-accent);">Hosted Public Mode</span>
                    <span style="display: inline-block; width: 7px; height: 7px; border-radius: 50%; background-color: var(--cs-accent); box-shadow: 0 0 6px var(--cs-accent);"></span>
                </div>
                <div style="font-size: 12px; font-weight: 600; color: var(--cs-text-strong); margin-top: 3px;">
                    In-Memory Session Processing
                </div>
                <div style="font-size: 11px; color: var(--cs-text-muted); margin-top: 3px; line-height: 1.4;">
                    Session-isolated database &bull; Zero permanent disk storage
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
        st.info(
            "Files uploaded to CloudSentry are transmitted to the hosted application server for temporary analysis. "
            "Do not upload secrets or confidential infrastructure data unless you are authorized and understand this processing arrangement."
        )
    else:
        st.markdown(
            """
            <div style="background-color: var(--cs-surface-raised); border: 1px solid var(--cs-border); border-radius: var(--cs-radius-sm); padding: 10px 12px; margin-bottom: 12px;">
                <div style="display: flex; align-items: center; justify-content: space-between;">
                    <span style="font-size: 11px; font-weight: 600; text-transform: uppercase; letter-spacing: 0.5px; color: var(--cs-text-secondary);">Operating Mode</span>
                    <span style="display: inline-block; width: 7px; height: 7px; border-radius: 50%; background-color: var(--cs-accent); box-shadow: 0 0 6px var(--cs-accent);"></span>
                </div>
                <div style="font-size: 12px; font-weight: 600; color: var(--cs-text-strong); margin-top: 3px;">
                    Local Desktop Mode
                </div>
                <div style="font-size: 11px; color: var(--cs-text-muted); margin-top: 3px;">
                    Offline static parsing &bull; Local SQLite persistence
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Workspace Switcher (Local Mode only)
        st.markdown("### Active Workspace")
        ws_options = [w["id"] for w in workspaces]
        ws_names = {w["id"]: f"{w['name']} ({w['environment']})" for w in workspaces}

        selected_ws = st.selectbox(
            "Select Workspace",
            options=ws_options,
            index=ws_options.index(st.session_state.active_workspace_id)
            if st.session_state.active_workspace_id in ws_options
            else 0,
            format_func=lambda x: ws_names.get(x, x),
            label_visibility="collapsed",
        )
        if selected_ws != st.session_state.active_workspace_id:
            st.session_state.active_workspace_id = selected_ws
            active_ws = db.get_workspace(selected_ws) or active_ws
            st.rerun()

        # Workspace Details Card (Essential information only)
        st.markdown(
            f"""
            <div style="background: var(--cs-surface-raised); border: 1px solid var(--cs-border); border-radius: var(--cs-radius-sm); padding: 8px 12px; margin-bottom: 12px; font-size: 12px;">
                <div style="color: var(--cs-text); margin-bottom: 3px;"><b>Environment:</b> <span style="color: var(--cs-text-secondary);">{active_ws.get("environment")}</span></div>
                <div style="color: var(--cs-text);"><b>Region:</b> <span style="color: var(--cs-text-secondary);">{active_ws.get("default_region")}</span></div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Create New Workspace Form Expander
        with st.expander("➕ Create New Workspace", expanded=False):
            with st.form("create_ws_form"):
                new_ws_name = st.text_input(
                    "Workspace Name", placeholder="e.g. Staging AWS Stack"
                )
                new_ws_desc = st.text_input("Description", placeholder="Pre-prod audit")
                new_ws_env = st.selectbox(
                    "Environment", ["Production", "Development", "Lab", "Assessment"]
                )
                new_ws_alias = st.text_input(
                    "Account Alias (Optional)", placeholder="aws-acct-alias"
                )
                new_ws_region = st.selectbox(
                    "Default Region",
                    ["us-east-1", "us-west-2", "eu-west-1", "ap-southeast-1"],
                )
                create_submitted = st.form_submit_button(
                    "Create Workspace", use_container_width=True
                )
                if create_submitted and new_ws_name.strip():
                    try:
                        new_w = db.create_workspace(
                            name=new_ws_name.strip(),
                            description=new_ws_desc.strip(),
                            environment=new_ws_env,
                            account_alias=new_ws_alias.strip()
                            if new_ws_alias
                            else None,
                            default_region=new_ws_region,
                        )
                        st.session_state.active_workspace_id = new_w["id"]
                        st.success(f"Created '{new_ws_name}'!")
                        st.rerun()
                    except Exception as e:
                        st.error(f"Error: {e}")

    # Active Assessment Status & Reset
    if st.session_state.tf_findings or st.session_state.ct_records:
        st.markdown("---")
        st.markdown("### Active Assessment")
        st.caption(f"Source: **{st.session_state.assessment_source or 'User Upload'}**")
        if st.button("Clear Active Assessment", use_container_width=True):
            reset_to_blank()
            st.info("Cleared active assessment.")
            st.rerun()


# Display any pipeline error
if st.session_state.get("pipeline_error"):
    st.error(f"Error: {st.session_state.pipeline_error}")


# -----------------------------------------------------------------------------
# Main Application Brand Header
# -----------------------------------------------------------------------------
icon_b64 = get_icon_svg_base64()
icon_img_tag = (
    f'<img src="data:image/svg+xml;base64,{icon_b64}" width="28" height="28" style="vertical-align: middle;" alt="CloudSentry" />'
    if icon_b64
    else '<span style="font-size: 20px;">🛡️</span>'
)

st.markdown(
    f"""
    <div style="display: flex; align-items: center; justify-content: space-between; padding: 10px 16px; background: var(--cs-surface); border: 1px solid var(--cs-border); border-radius: var(--cs-radius-md); margin-bottom: 16px; box-shadow: var(--cs-shadow-sm); flex-wrap: wrap; gap: 8px;">
        <div style="display: flex; align-items: center; gap: 10px;">
            {icon_img_tag}
            <div>
                <span style="font-size: 15px; font-weight: 700; color: var(--cs-text-strong); letter-spacing: -0.3px;">Cloud<span style="color: var(--cs-accent);">Sentry</span></span>
                <span style="font-size: 10px; font-weight: 600; color: var(--cs-text-secondary); background: var(--cs-surface-raised); border: 1px solid var(--cs-border-soft); padding: 2px 6px; border-radius: var(--cs-radius-sm); margin-left: 8px; letter-spacing: 0.5px;">{"PUBLIC SERVICE" if is_hosted else "LOCAL WORKBENCH"}</span>
            </div>
        </div>
        <div style="display: flex; align-items: center; gap: 12px; font-size: 12px; color: var(--cs-text-secondary);">
            <span>Workspace: <strong style="color: var(--cs-text-strong);">{active_ws.get("name")}</strong> ({active_ws.get("environment")})</span>
            <span style="color: var(--cs-border);">|</span>
            <span style="background: var(--cs-surface-raised); color: var(--cs-accent); border: 1px solid var(--cs-border); padding: 2px 8px; border-radius: var(--cs-radius-sm); font-size: 11px; font-weight: 600; display: inline-flex; align-items: center; gap: 5px;">
                <span style="display: inline-block; width: 6px; height: 6px; border-radius: 50%; background-color: var(--cs-accent);"></span>
                {"IN-MEMORY SESSION" if is_hosted else "OFFLINE SANDBOX"} &bull; v{__version__}
            </span>
        </div>
    </div>
    """,
    unsafe_allow_html=True,
)


# -----------------------------------------------------------------------------
# Main Tabs Navigation (7 Core User Tasks)
# -----------------------------------------------------------------------------
tabs = st.tabs(
    [
        "Overview",
        "Terraform Security",
        "CloudTrail Analysis",
        "Security Rules",
        "Baseline Policies",
        "Remediation & Verification",
        "Assessment History & Reports",
    ]
)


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
        return '<span class="status-badge status-low">LOW</span>'
    elif s in ("FIXED", "FIXED_VERIFIED", "VERIFIED"):
        return '<span class="status-badge status-fixed">FIXED</span>'
    elif s == "ACCEPTED_RISK":
        return '<span class="status-badge status-accepted">ACCEPTED RISK</span>'
    elif s == "REOPENED":
        return '<span class="status-badge status-reopened">REOPENED</span>'
    return f'<span class="status-badge status-info">{s}</span>'


# =============================================================================
# TAB 1: EXECUTIVE OVERVIEW
# =============================================================================
with tabs[0]:
    st.title("CloudSentry")
    st.markdown(
        """
        <div style="font-size: 13px; font-weight: 600; color: var(--cs-accent); text-transform: uppercase; letter-spacing: 0.5px; margin-top: -8px; margin-bottom: 8px;">
            Cloud Security Assessment & Investigation
        </div>
        <p style="font-size: 14px; color: var(--cs-text-secondary); line-height: 1.5; margin-bottom: 20px; max-width: 800px;">
            Assess Terraform infrastructure and investigate AWS CloudTrail records to identify cloud security weaknesses.
        </p>
        """,
        unsafe_allow_html=True,
    )

    all_scans = db.list_scans(workspace_id=st.session_state.active_workspace_id)
    user_scans = [s for s in all_scans if is_user_scan(s)]
    internal_scans = [s for s in all_scans if not is_user_scan(s)]
    has_active_assessment = bool(
        st.session_state.tf_findings or st.session_state.ct_records
    )

    if has_active_assessment:
        # Active assessment loaded: display metrics, source metadata, and findings grid
        is_synthetic = st.session_state.is_synthetic_demo
        badge_html = (
            '<span class="tech-tag" style="background: var(--cs-med-bg); color: var(--cs-med-text); border: 1px solid var(--cs-med-border); font-weight: 600;">OFFLINE SAMPLE FIXTURE (TESTING ONLY)</span>'
            if is_synthetic
            else '<span class="tech-tag" style="background: var(--cs-fixed-bg); color: var(--cs-fixed-text); border: 1px solid var(--cs-fixed-border); font-weight: 600;">LOCAL USER ASSESSMENT</span>'
        )
        src_name = st.session_state.assessment_source or (
            "Operation Exposed Cloud (Sample)" if is_synthetic else "User Upload"
        )
        timestamp_str = st.session_state.assessment_timestamp or "Active Session"

        st.markdown(
            f"""
            <div class="workbench-panel" style="margin-bottom: 16px;">
                <div style="display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 8px;">
                    <div>
                        <div class="panel-title">Active Infrastructure Security Assessment</div>
                        <div class="panel-subtitle">
                            Workspace: <b>{active_ws.get("name")}</b> ({active_ws.get("environment")}) &bull; Data Source: <b>{src_name}</b> &bull; Assessed: <b>{timestamp_str}</b>
                        </div>
                    </div>
                    {badge_html}
                </div>
                <div style="margin-top: 10px; display: flex; gap: 8px; flex-wrap: wrap;">
                    <span class="tech-tag">Source: {src_name}</span>
                    <span class="tech-tag">Timestamp: {timestamp_str}</span>
                    <span class="tech-tag">Status: COMPLETED</span>
                    <span class="tech-tag">Scan ID: {st.session_state.get("last_scan_id", "Active")}</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

        # Technical Summary Metric Strip
        crit_count = sum(
            1 for f in st.session_state.tf_findings if f.severity.value == "CRITICAL"
        )
        high_count = sum(
            1 for f in st.session_state.tf_findings if f.severity.value == "HIGH"
        )
        total_events = len(st.session_state.ct_records)
        total_alerts = len(st.session_state.ct_alerts)
        fixed_count = sum(
            1
            for v in st.session_state.verifications
            if v.remediation_status.value in ("FIXED", "FIXED_VERIFIED")
        )
        total_verifs = len(st.session_state.verifications)
        total_tf = len(st.session_state.tf_findings)

        st.markdown(
            f"""
            <div class="metric-strip">
                <div class="metric-cell">
                    <div class="metric-num" style="color: var(--cs-crit-text);">{crit_count}</div>
                    <div class="metric-label">Critical Weaknesses</div>
                    <div class="metric-detail">{crit_count} of {total_tf} total findings</div>
                </div>
                <div class="metric-cell">
                    <div class="metric-num" style="color: var(--cs-high-text);">{high_count}</div>
                    <div class="metric-label">High Severity Risks</div>
                    <div class="metric-detail">{high_count} of {total_tf} total findings</div>
                </div>
                <div class="metric-cell">
                    <div class="metric-num" style="color: var(--cs-text-strong);">{total_events}</div>
                    <div class="metric-label">CloudTrail Events</div>
                    <div class="metric-detail">Normalized UTC records</div>
                </div>
                <div class="metric-cell">
                    <div class="metric-num" style="color: var(--cs-accent);">{total_alerts}</div>
                    <div class="metric-label">Active Detections</div>
                    <div class="metric-detail">{total_alerts} suspicious indicators</div>
                </div>
                <div class="metric-cell">
                    <div class="metric-num" style="color: var(--cs-fixed-text);">{fixed_count}/{total_verifs if total_verifs else 0}</div>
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

            if st.session_state.tf_findings:
                for f in st.session_state.tf_findings[:4]:
                    badge = format_severity_badge(f.severity.value)
                    st.markdown(
                        f"""
                        <div style="display: flex; justify-content: space-between; align-items: center; padding: 10px 12px; background: var(--cs-surface-raised); border: 1px solid var(--cs-border-soft); border-radius: var(--cs-radius-sm); margin-bottom: 8px;">
                            <div>
                                <div style="font-weight: 600; font-size: 13px; color: var(--cs-text-strong);">{f.rule_name}</div>
                                <div style="font-size: 11px; color: var(--cs-text-muted); font-family: 'SFMono-Regular', Menlo, Consolas, monospace;">{f.affected_resource}</div>
                            </div>
                            {badge}
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
            else:
                st.info(
                    "No Terraform findings in active assessment. Upload a configuration in the Terraform Scanner tab."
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

            if st.session_state.ct_alerts:
                for a in st.session_state.ct_alerts[:4]:
                    badge = format_severity_badge(a.severity.value)
                    st.markdown(
                        f"""
                        <div style="display: flex; justify-content: space-between; align-items: center; padding: 10px 12px; background: var(--cs-surface-raised); border: 1px solid var(--cs-border-soft); border-radius: var(--cs-radius-sm); margin-bottom: 8px;">
                            <div>
                                <div style="font-weight: 600; font-size: 13px; color: var(--cs-text-strong);">{a.title}</div>
                                <div style="font-size: 11px; color: var(--cs-text-muted); font-family: 'SFMono-Regular', Menlo, Consolas, monospace;">Rule: {a.rule_id} &bull; Supporting Events: {len(a.supporting_event_ids)}</div>
                            </div>
                            {badge}
                        </div>
                        """,
                        unsafe_allow_html=True,
                    )
            else:
                st.info(
                    "No CloudTrail detections in active assessment. Upload an audit log in the CloudTrail Investigator tab."
                )

            st.markdown("</div>", unsafe_allow_html=True)

    elif user_scans:
        # Latest user assessment summary when no active session assessment is running
        latest = user_scans[0]
        files_str = ", ".join(latest.get("uploaded_filenames", [])) or "User Upload"
        st.markdown(
            f"""
            <div class="workbench-panel" style="margin-bottom: 20px; padding: 16px 20px;">
                <div style="display: flex; justify-content: space-between; align-items: flex-start; flex-wrap: wrap; gap: 8px;">
                    <div>
                        <div class="panel-title" style="font-size: 16px; margin-bottom: 4px;">Latest Assessment in this Workspace</div>
                        <div style="font-size: 12px; color: var(--cs-text-secondary);">
                            Scan ID: <code style="color: var(--cs-accent);">{latest["id"]}</code> &bull; Assessed: <b>{latest["created_at"][:19]} UTC</b> &bull; Status: <b>{latest.get("status", "COMPLETED")}</b>
                        </div>
                    </div>
                    <span class="status-badge status-fixed">COMPLETED</span>
                </div>
                <div style="margin-top: 10px; display: flex; gap: 8px; flex-wrap: wrap;">
                    <span class="tech-tag">Type: {latest["scan_type"]}</span>
                    <span class="tech-tag">Source: {latest.get("input_source", "USER_UPLOAD")}</span>
                    <span class="tech-tag">Target: {files_str}</span>
                    <span class="tech-tag">Findings: {latest.get("findings_count", 0)}</span>
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Simplified Start an Assessment action cards
    st.markdown("### Start an Assessment")
    col_act1, col_act2 = st.columns(2, gap="medium")
    with col_act1:
        st.markdown(
            """
            <div class="workbench-panel" style="height: 100%; border: 1px solid var(--cs-border-soft); padding: 18px 20px;">
                <div style="font-weight: 700; font-size: 16px; color: var(--cs-text-strong); margin-bottom: 8px;">
                    1. Start Terraform Assessment
                </div>
                <p style="font-size: 13px; color: var(--cs-text-secondary); line-height: 1.5; margin-bottom: 14px;">
                    Upload and scan Terraform configurations (<code>.tf</code>, <code>.tf.json</code>, or <code>.zip</code> archives). Evaluates HCL structure for misconfigurations and security risks.
                </p>
                <div style="font-size: 12px; color: var(--cs-accent); font-weight: 600;">
                    &rarr; Switch to the <b>Terraform Security</b> tab to upload files.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )
    with col_act2:
        st.markdown(
            """
            <div class="workbench-panel" style="height: 100%; border: 1px solid var(--cs-border-soft); padding: 18px 20px;">
                <div style="font-weight: 700; font-size: 16px; color: var(--cs-text-strong); margin-bottom: 8px;">
                    2. Investigate CloudTrail Records
                </div>
                <p style="font-size: 13px; color: var(--cs-text-secondary); line-height: 1.5; margin-bottom: 14px;">
                    Ingest exported AWS CloudTrail logs (<code>.json</code> or <code>.jsonl</code>). Analyzes audit trails for suspicious activity, defense impairment, and policy deviations.
                </p>
                <div style="font-size: 12px; color: var(--cs-accent); font-weight: 600;">
                    &rarr; Switch to the <b>CloudTrail Analysis</b> tab to upload audit records.
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )

    # Recent Assessments Section
    st.markdown("---")
    st.markdown("### Recent Assessments")

    if internal_scans:
        show_internal = st.checkbox(
            "Include internal validation records",
            value=False,
            key="ov_show_internal_records",
        )
        visible_scans = all_scans if show_internal else user_scans
    else:
        visible_scans = user_scans

    if visible_scans:
        scan_table_data = [
            {
                "Scan ID": s["id"],
                "Timestamp (UTC)": s["created_at"][:19],
                "Type": s["scan_type"],
                "Source": s.get("input_source", "UPLOAD"),
                "Items Processed": s.get("processed_count", 0),
                "Findings Found": s.get("findings_count", 0),
                "Status": s.get("status", "COMPLETED"),
            }
            for s in visible_scans[:5]
        ]
        st.dataframe(scan_table_data, use_container_width=True)
    else:
        st.info("No assessments yet.")


# =============================================================================
# TAB 2: TERRAFORM SECURITY
# =============================================================================
with tabs[1]:
    st.markdown(
        """
        <div class="panel-header">
            <div class="panel-title">Terraform Security</div>
            <div class="panel-subtitle">
                Terraform Infrastructure Security Assessment &bull; Deterministic HCL AST evaluation across 17 preventative security rules.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Contextual Help Expander
    with st.expander("ℹ️ Assessment Scope & Upload Guidelines", expanded=False):
        st.markdown(
            """
            - **Accepted Formats:** Single `.tf` files, `.tf.json` files, or `.zip` archives containing Terraform projects.
            - **Excluded Files:** Do not upload `.tfstate` files; state files contain runtime outputs and sensitive secrets.
            - **Offline Static Scope:** Evaluation is performed strictly on parsed Abstract Syntax Trees (AST). No AWS credentials, live API calls, or cloud deployments are made.
            - **Upload Limits:** Maximum 10MB (5MB in Hosted Public Mode), max 25MB uncompressed for archives.
            """
        )

    # Prominent Upload Box
    st.markdown(
        """
        <div class="workbench-panel" style="padding: 16px 20px; margin-bottom: 16px;">
            <div style="font-weight: 700; font-size: 15px; color: var(--cs-text-strong); margin-bottom: 4px;">
                Upload Terraform Infrastructure Code or Project Archive
            </div>
            <div style="font-size: 12px; color: var(--cs-text-secondary); line-height: 1.5; margin-bottom: 12px;">
                Upload an authorized Terraform configuration file (<code>.tf</code>, <code>.tf.json</code>) or a complete project archive (<code>.zip</code>). All files are parsed locally in an isolated memory buffer with zero network transmission.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    uploaded_tf = st.file_uploader(
        "Upload Terraform configuration or project archive (.tf, .tf.json, .zip)",
        type=["tf", "json", "zip"],
        key="tf_uploader",
    )
    if uploaded_tf:
        raw_fname = uploaded_tf.name
        if st.session_state.get("last_uploaded_tf_name") != raw_fname:
            try:
                raw_bytes = uploaded_tf.getvalue()
                val_res = validate_uploaded_file(
                    raw_bytes, raw_fname, is_hosted=is_hosted
                )
                tf_engine = TerraformEngine()

                if val_res.is_archive:
                    with session_temp_dir(prefix="cs_tf_zip_") as td:
                        extracted = safe_extract_zip(raw_bytes, td)
                        parsed = tf_engine.parser.parse_directory(td)
                        findings = tf_engine.analyze_parsed_files(parsed)
                        st.session_state.tf_findings = findings
                        st.session_state.vuln_content = ""
                        st.session_state.assessment_source = f"Archive: {val_res.sanitized_filename} ({len(extracted)} files)"
                        st.session_state.assessment_timestamp = datetime.now(
                            timezone.utc
                        ).strftime("%Y-%m-%d %H:%M:%S UTC")
                        st.session_state.is_synthetic_demo = False
                        st.session_state.last_uploaded_tf_name = raw_fname

                        scan_id = db.record_scan(
                            workspace_id=st.session_state.active_workspace_id,
                            scan_type="TERRAFORM",
                            input_source="USER_UPLOAD",
                            uploaded_filenames=[val_res.sanitized_filename],
                            processed_count=len(extracted),
                            ruleset_version="2.0.0",
                            findings=[f.model_dump() for f in findings],
                            status="COMPLETED",
                        )
                        st.session_state.last_scan_id = scan_id
                        st.success(
                            f"Extracted and scanned {len(extracted)} files from {val_res.sanitized_filename} ({len(findings)} findings)!"
                        )
                else:
                    content = raw_bytes.decode("utf-8")
                    findings = tf_engine.analyze_content(
                        content, source_file=val_res.sanitized_filename
                    )
                    st.session_state.vuln_content = content
                    st.session_state.tf_findings = findings
                    st.session_state.assessment_source = (
                        f"Terraform: {val_res.sanitized_filename}"
                    )
                    st.session_state.assessment_timestamp = datetime.now(
                        timezone.utc
                    ).strftime("%Y-%m-%d %H:%M:%S UTC")
                    st.session_state.is_synthetic_demo = False
                    st.session_state.last_uploaded_tf_name = raw_fname

                    scan_id = db.record_scan(
                        workspace_id=st.session_state.active_workspace_id,
                        scan_type="TERRAFORM",
                        input_source="USER_UPLOAD",
                        uploaded_filenames=[val_res.sanitized_filename],
                        processed_count=1,
                        ruleset_version="2.0.0",
                        findings=[f.model_dump() for f in findings],
                        status="COMPLETED",
                    )
                    st.session_state.last_scan_id = scan_id
                    st.success(
                        f"Scanned {val_res.sanitized_filename} — identified {len(findings)} configuration findings."
                    )
            except UploadSecurityError as e:
                st.error(f"Upload rejected: {e}")
            except Exception as e:
                st.error(f"Failed to parse Terraform file: {e}")

    # Static Evaluation Disclaimer Banner
    st.markdown(
        """
        <div style="background: var(--cs-surface-raised); border: 1px solid var(--cs-border); border-radius: var(--cs-radius-sm); padding: 10px 14px; margin: 12px 0; font-size: 12px; color: var(--cs-text-muted);">
            <b>Evaluation Limitations:</b> Assessment evaluates static configuration declarations against deterministic AST rules. Dynamic variables, external modules, and runtime state are evaluated in static context.
        </div>
        """,
        unsafe_allow_html=True,
    )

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
        search_query = st.text_input(
            "Search findings by rule ID, resource address, or keyword", ""
        )
    st.markdown("</div>", unsafe_allow_html=True)

    filtered_findings = [
        f
        for f in st.session_state.tf_findings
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
            line_info = (
                f"Lines {f.line_start}–{f.line_end}"
                if f.line_start
                else "Line Range N/A"
            )

            with st.container():
                st.markdown(
                    f"""
                    <div class="workbench-panel" style="padding: 14px 18px; margin-bottom: 12px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                            <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                                {sev_badge}
                                <span style="font-weight: 700; font-size: 14px; color: var(--cs-text-strong);">{f.rule_name}</span>
                                <span class="tech-tag">{f.rule_id}</span>
                            </div>
                            <span class="tech-tag">{line_info}</span>
                        </div>
                        <div style="font-size: 12px; color: var(--cs-text-muted); margin-bottom: 6px;">
                            <strong style="color: var(--cs-text-secondary);">Affected Resource:</strong> <code>{f.affected_resource}</code> &bull; Source: <code>{f.source_file}</code>
                        </div>
                        <div style="font-size: 13px; color: var(--cs-text); margin-bottom: 6px;">
                            {f.description}
                        </div>
                        <div class="code-evidence">
                            <strong style="color: var(--cs-text-secondary);">Evidence:</strong> {f.evidence_text}
                        </div>
                        <div class="remediation-guidance">
                            <strong style="color: var(--cs-text-strong);">Remediation:</strong> {f.recommended_remediation}
                        </div>
                    </div>
                    """,
                    unsafe_allow_html=True,
                )


# =============================================================================
# TAB 3: CLOUDTRAIL ANALYSIS
# =============================================================================
with tabs[2]:
    st.markdown(
        """
        <div class="panel-header">
            <div class="panel-title">CloudTrail Analysis</div>
            <div class="panel-subtitle">
                AWS CloudTrail Audit Log Investigation &bull; Normalized UTC audit events, fault-tolerant ingestion, behavioral baseline checks, and stateful attack sequence correlation.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Contextual Help Expander
    with st.expander("ℹ️ Investigation Scope & Log Formats", expanded=False):
        st.markdown(
            """
            - **Accepted Formats:** Exported AWS CloudTrail `.json` (JSON array or standard `{"Records": [...]}` envelope) and line-delimited `.jsonl` files.
            - **Processing Pipeline:** Local parsing, UTC timestamp normalization, event deduplication, defense impairment detection, and stateful multi-event sequence correlation.
            - **Privacy:** Entirely processed in local session memory. Zero network egress, zero third-party telemetry or log forwarding.
            - **Upload Limits:** Maximum 10MB (5MB in Hosted Public Mode).
            """
        )

    # Prominent Upload Box
    st.markdown(
        """
        <div class="workbench-panel" style="padding: 16px 20px; margin-bottom: 16px;">
            <div style="font-weight: 700; font-size: 15px; color: var(--cs-text-strong); margin-bottom: 4px;">
                Ingest AWS CloudTrail Export Log (.json or .jsonl)
            </div>
            <div style="font-size: 12px; color: var(--cs-text-secondary); line-height: 1.5; margin-bottom: 12px;">
                Upload standard exported CloudTrail JSON arrays, single Records JSON objects, or line-delimited <code>.jsonl</code> logs. Ingestion parses event records, normalizes event timestamps to UTC, and triggers 7 detective rules offline.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    uploaded_ct = st.file_uploader(
        "Upload CloudTrail audit log file (.json, .jsonl)",
        type=["json", "jsonl"],
        key="ct_uploader",
    )
    if uploaded_ct:
        raw_ct_fname = uploaded_ct.name
        if st.session_state.get("last_uploaded_ct_name") != raw_ct_fname:
            try:
                raw_ct_bytes = uploaded_ct.getvalue()
                val_ct_res = validate_uploaded_file(
                    raw_ct_bytes, raw_ct_fname, is_hosted=is_hosted
                )
                content = raw_ct_bytes.decode("utf-8")
                ct_parser = CloudTrailParser()
                records = ct_parser.parse_string(
                    content, source_name=val_ct_res.sanitized_filename
                )
                sorted_records = ct_parser.sort_chronologically(records)

                det_engine = DetectionEngine()
                alerts = det_engine.analyze(sorted_records)

                st.session_state.ct_records = sorted_records
                st.session_state.ct_alerts = alerts
                st.session_state.ct_content = content
                st.session_state.assessment_source = (
                    f"CloudTrail: {val_ct_res.sanitized_filename}"
                )
                st.session_state.assessment_timestamp = datetime.now(
                    timezone.utc
                ).strftime("%Y-%m-%d %H:%M:%S UTC")
                st.session_state.is_synthetic_demo = False
                st.session_state.last_uploaded_ct_name = raw_ct_fname
                st.session_state.pipeline_error = None

                # Baseline check if baseline profile exists
                if st.session_state.baseline_content:
                    try:
                        b_profile = BaselineProfile(
                            **json.loads(st.session_state.baseline_content)
                        )
                        b_analyzer = BaselineAnalyzer(b_profile)
                        st.session_state.baseline_deviations = b_analyzer.analyze(
                            sorted_records
                        )
                    except Exception:
                        st.session_state.baseline_deviations = []

                # Persist scan to SQLite
                scan_id = db.record_scan(
                    workspace_id=st.session_state.active_workspace_id,
                    scan_type="CLOUDTRAIL",
                    input_source="USER_UPLOAD",
                    uploaded_filenames=[val_ct_res.sanitized_filename],
                    processed_count=len(sorted_records),
                    ruleset_version="2.0.0",
                    findings=[],
                    status="COMPLETED",
                )
                st.session_state.last_scan_id = scan_id

                status_msg = f"Parsed {len(sorted_records)} normalized CloudTrail events from {val_ct_res.sanitized_filename} ({len(alerts)} detective alerts triggered)."
                extra_notes = []
                if ct_parser.duplicate_count > 0:
                    extra_notes.append(
                        f"{ct_parser.duplicate_count} duplicate event(s) deduplicated"
                    )
                if ct_parser.invalid_timestamp_count > 0:
                    extra_notes.append(
                        f"{ct_parser.invalid_timestamp_count} event(s) with unavailable timestamps"
                    )
                if extra_notes:
                    status_msg += f" [{', '.join(extra_notes)}]."
                st.success(status_msg)

                if ct_parser.last_parse_warnings:
                    with st.expander(
                        f"Ingestion Warnings ({len(ct_parser.last_parse_warnings)})",
                        expanded=False,
                    ):
                        for w in ct_parser.last_parse_warnings:
                            st.caption(f"• {w}")
            except UploadSecurityError as e:
                st.error(f"Upload rejected: {e}")
            except Exception as e:
                st.session_state.pipeline_error = f"CloudTrail parsing failed: {e}"
                st.error(f"Error parsing CloudTrail log: {e}")

    # Active CloudTrail Security Detections
    if st.session_state.ct_alerts:
        st.markdown(
            f"#### Active CloudTrail Security Detections ({len(st.session_state.ct_alerts)})"
        )
        for a in st.session_state.ct_alerts:
            sev_badge = format_severity_badge(a.severity.value)
            eids_str = ", ".join(
                f"<code>{eid}</code>" for eid in a.supporting_event_ids
            )
            st.markdown(
                f"""
                <div class="workbench-panel" style="margin-bottom: 12px; padding: 14px 18px;">
                    <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                        <div style="display: flex; align-items: center; gap: 8px;">
                            {sev_badge}
                            <span style="font-weight: 700; font-size: 14px; color: var(--cs-text-strong);">{a.title}</span>
                        </div>
                        <span class="tech-tag">{a.rule_id}</span>
                    </div>
                    <p style="font-size: 13px; color: var(--cs-text); margin: 6px 0;">{a.explanation}</p>
                    <div style="font-size: 12px; color: var(--cs-text-muted); margin-top: 6px;">
                        <strong style="color: var(--cs-text-secondary);">Supporting Events:</strong> {eids_str} &bull;
                        <strong style="color: var(--cs-text-secondary);">MITRE ATT&CK:</strong> <code>{a.mitre_technique or "N/A"}</code>
                    </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    # Event Stream Filters
    st.markdown("#### Chronological Audit Event Stream")
    st.markdown('<div class="filter-bar">', unsafe_allow_html=True)
    f1, f2, f3 = st.columns(3)
    with f1:
        ev_filter = st.text_input("Filter by Event Name (e.g. PutBucketPolicy)", "")
    with f2:
        ident_filter = st.text_input(
            "Filter by User/Principal (e.g. contractor-dev)", ""
        )
    with f3:
        region_filter = st.text_input("Filter by AWS Region (e.g. us-east-1)", "")
    st.markdown("</div>", unsafe_allow_html=True)

    filtered_records = [
        r
        for r in st.session_state.ct_records
        if (not ev_filter or ev_filter.lower() in r.event_name.lower())
        and (
            not ident_filter
            or ident_filter.lower() in (r.user_name or r.arn or "").lower()
        )
        and (not region_filter or region_filter.lower() in r.aws_region.lower())
    ]

    st.markdown(
        f"**Displaying {len(filtered_records)} Normalized Event(s) (Chronological Order):**"
    )

    records_table = [
        {
            "UTC Timestamp": (
                r.event_time.strftime("%Y-%m-%d %H:%M:%S")
                if (r.timestamp_valid and r.event_time is not None)
                else "Timestamp unavailable"
            ),
            "Event Name": r.event_name,
            "Principal": r.user_name or r.arn or r.principal_id or "Unavailable",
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
            format_func=lambda i: (
                f"[{filtered_records[i].event_time.strftime('%H:%M:%S') if (filtered_records[i].timestamp_valid and filtered_records[i].event_time is not None) else 'Timestamp unavailable'}] {filtered_records[i].event_name} by {filtered_records[i].user_name or 'N/A'}"
            ),
        )
        st.json(filtered_records[selected_idx].raw_json)


# =============================================================================
# TAB 4: DETECTION RULES (CENTRAL RULE CATALOG)
# =============================================================================
with tabs[3]:
    st.markdown(
        """
        <div class="panel-header">
            <div class="panel-title">Central Security Rule Catalog (24 Rules Indexed)</div>
            <div class="panel-subtitle">
                Comprehensive index of 17 Preventative IaC (Terraform HCL AST) rules and 7 Detective CloudTrail (Audit Log) rules with MITRE ATT&CK mappings, detection conditions, and test references.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    catalog = RuleCatalog()

    # Rule Catalog Filter Bar
    st.markdown('<div class="filter-bar">', unsafe_allow_html=True)
    rc_col1, rc_col2, rc_col3 = st.columns([2, 1, 1])
    with rc_col1:
        rc_search = st.text_input(
            "Search rules by keyword, rule ID, or description", "", key="rules_search"
        )
    with rc_col2:
        rc_type_filter = st.selectbox(
            "Rule Engine Type",
            ["All Types (24)", "Preventative IaC (17)", "Detective CloudTrail (7)"],
        )
    with rc_col3:
        rc_sev_filter = st.selectbox(
            "Filter Severity",
            ["All Severities", "CRITICAL", "HIGH", "MEDIUM", "LOW"],
        )
    st.markdown("</div>", unsafe_allow_html=True)

    # Translate selection
    target_type = None
    if "Preventative" in rc_type_filter:
        target_type = "PREVENTATIVE_IAC"
    elif "Detective" in rc_type_filter:
        target_type = "DETECTIVE_CLOUDTRAIL"

    target_sev = rc_sev_filter if rc_sev_filter != "All Severities" else None

    matched_rules = catalog.list_rules(
        rule_type=target_type,
        severity=target_sev,
        search_query=rc_search.strip() if rc_search.strip() else None,
    )

    st.caption(
        f"Displaying **{len(matched_rules)}** of **24** indexed security rules in CloudSentry v{__version__}:"
    )

    for r in matched_rules:
        sev_badge = format_severity_badge(r.severity)
        type_badge = (
            '<span class="tech-tag" style="background: var(--cs-surface-raised); color: var(--cs-accent); border: 1px solid var(--cs-border);">PREVENTATIVE IAC</span>'
            if r.rule_type == "PREVENTATIVE_IAC"
            else '<span class="tech-tag" style="background: var(--cs-surface-raised); color: var(--cs-info-text); border: 1px solid var(--cs-border);">DETECTIVE CLOUDTRAIL</span>'
        )
        st.markdown(
            f"""
            <div class="workbench-panel" style="margin-bottom: 12px; padding: 14px 18px;">
                <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                    <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap;">
                        {sev_badge}
                        {type_badge}
                        <span style="font-weight: 700; font-size: 14px; color: var(--cs-text-strong);">{r.rule_name}</span>
                    </div>
                    <span class="tech-tag"><b>{r.rule_id}</b> &bull; v{r.rule_version}</span>
                </div>
                <div style="font-size: 13px; color: var(--cs-text); margin-bottom: 6px;">
                    {r.description}
                </div>
                <div style="font-size: 12px; color: var(--cs-text-muted); margin-bottom: 6px;">
                    <strong style="color: var(--cs-text-secondary);">Detection Condition:</strong> <code>{r.detection_conditions}</code><br/>
                    <strong style="color: var(--cs-text-secondary);">Category:</strong> {r.category} &bull;
                    <strong style="color: var(--cs-text-secondary);">MITRE ATT&CK:</strong> <code>{r.mitre_attack or "N/A"}</code>
                </div>
                <div class="remediation-guidance">
                    <strong style="color: var(--cs-text-strong);">Remediation Guidance:</strong> {r.remediation_guidance}
                </div>
            </div>
            """,
            unsafe_allow_html=True,
        )


# =============================================================================
# TAB 5: BASELINE POLICIES
# =============================================================================
with tabs[4]:
    st.markdown(
        """
        <div class="panel-header">
            <div class="panel-title">Baseline Policies</div>
            <div class="panel-subtitle">
                Baseline Deviation Analysis &bull; Configure expected operating regions and IAM principals for behavioral anomaly detection.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    # Baseline Profile Editor for Current Workspace
    with st.expander("⚙️ Manage Workspace Baseline Profile", expanded=False):
        ws_base = db.get_baseline(st.session_state.active_workspace_id)
        if not ws_base:
            ws_base = {
                "profile_name": f"{active_ws.get('name')} Baseline",
                "allowed_regions": ["us-east-1"],
                "allowed_principals": ["admin-auditor"],
                "allowed_roles": [],
                "sensitive_unapproved_actions": [
                    "StopLogging",
                    "DeleteTrail",
                    "DeleteBucketPolicy",
                ],
                "is_configured": True,
            }

        with st.form("edit_baseline_form"):
            b_name = st.text_input(
                "Baseline Profile Name", value=ws_base["profile_name"]
            )
            b_configured = st.checkbox(
                "Baseline Profile Active / Configured",
                value=ws_base.get("is_configured", True),
            )
            b_regions = st.text_area(
                "Approved AWS Regions (one per line)",
                value="\n".join(ws_base["allowed_regions"]),
            )
            b_principals = st.text_area(
                "Approved IAM Principals (one per line)",
                value="\n".join(ws_base["allowed_principals"]),
            )
            save_base = st.form_submit_button(
                "Save Baseline to Workspace", type="primary"
            )
            if save_base:
                new_regions = [r.strip() for r in b_regions.splitlines() if r.strip()]
                new_principals = [
                    p.strip() for p in b_principals.splitlines() if p.strip()
                ]
                db.save_baseline(
                    workspace_id=st.session_state.active_workspace_id,
                    profile_name=b_name,
                    allowed_regions=new_regions,
                    allowed_principals=new_principals,
                    allowed_roles=[],
                    sensitive_unapproved_actions=ws_base[
                        "sensitive_unapproved_actions"
                    ],
                    is_configured=b_configured,
                )
                st.session_state.baseline_content = json.dumps(
                    {
                        "profile_name": b_name,
                        "allowed_regions": new_regions,
                        "allowed_principals": new_principals,
                        "allowed_roles": [],
                        "sensitive_unapproved_actions": ws_base[
                            "sensitive_unapproved_actions"
                        ],
                    },
                    indent=2,
                )
                run_full_pipeline()
                st.success("Workspace baseline updated & re-evaluated!")
                st.rerun()

    # Check if baseline is configured
    try:
        cur_base_dict = json.loads(st.session_state.baseline_content)
        is_cfg = cur_base_dict.get("is_configured", True)
    except Exception:
        is_cfg = True

    if not is_cfg:
        st.warning(
            "Baseline not configured. Configure expected activity before interpreting deviations."
        )

    st.markdown(
        f"**Identified Deviations ({len(st.session_state.baseline_deviations)}):**"
    )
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
                                <span style="font-weight: 700; color: var(--cs-text-strong); font-size: 14px;">{dev.title}</span>
                            </div>
                            <span class="tech-tag">{dev.rule_id}</span>
                        </div>
                        <div style="font-size: 13px; color: var(--cs-text); margin-bottom: 6px;">
                            {dev.explanation}
                        </div>
                        <div class="remediation-guidance">
                            <strong style="color: var(--cs-text-strong);">Remediation:</strong> {dev.remediation}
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
            <div class="panel-title">Remediation & Verification</div>
            <div class="panel-subtitle">
                Remediation & Independent Verification &bull; Re-evaluate remediated configurations against identical rule engines with unified diff proof.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <div class="workbench-panel" style="padding: 14px 18px; margin-bottom: 16px; border-left: 3px solid var(--cs-accent);">
            <div style="font-weight: 600; color: var(--cs-text-strong); font-size: 13px; margin-bottom: 2px;">
                Independent Static Verification
            </div>
            <div style="font-size: 12px; color: var(--cs-text-secondary); line-height: 1.5;">
                CloudSentry performs independent static verification by re-evaluating remediated configurations against the exact same rule engine. CloudSentry never mutates live cloud infrastructure.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    st.markdown(
        """
        <div class="workbench-panel" style="padding: 16px 20px; margin-bottom: 16px;">
            <div style="font-weight: 700; font-size: 15px; color: var(--cs-text-strong); margin-bottom: 4px;">
                Verify Remediated Terraform Configuration
            </div>
            <div style="font-size: 12px; color: var(--cs-text-secondary); line-height: 1.5; margin-bottom: 12px;">
                Upload a hardened or remediated version of your Terraform configuration (<code>.tf</code>). CloudSentry executes the exact same AST rules against both files to verify that findings are resolved without regressions.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    uploaded_rem = st.file_uploader(
        "Upload remediated Terraform configuration (.tf) to verify fixes:",
        type=["tf"],
        key="rem_uploader",
    )
    if uploaded_rem:
        raw_rem_fname = uploaded_rem.name
        raw_rem_bytes = uploaded_rem.getvalue()
        try:
            val_rem_res = validate_uploaded_file(
                raw_rem_bytes, raw_rem_fname, is_hosted=is_hosted
            )
            rem_content = raw_rem_bytes.decode("utf-8")
            st.session_state.rem_content = rem_content
            if st.session_state.vuln_content:
                tf_engine = TerraformEngine()
                verifier = RemediationVerifier(tf_engine)
                verifs, _, diff_str = verifier.verify_configurations(
                    original_content=st.session_state.vuln_content,
                    remediated_content=rem_content,
                    original_file_name="original.tf",
                    remediated_file_name=val_rem_res.sanitized_filename,
                )
                st.session_state.verifications = verifs
                st.session_state.diff_str = diff_str
                st.success(f"Verification complete: {len(verifs)} rules evaluated.")
            else:
                st.info(
                    "Upload an initial configuration in the Terraform Security tab first to enable before-and-after comparison."
                )
        except UploadSecurityError as e:
            st.error(f"Upload rejected: {e}")
        except Exception as e:
            st.error(f"Verification failed: {e}")

    if hasattr(st.session_state, "verifications") and st.session_state.verifications:
        v_col1, v_col2 = st.columns([1, 1], gap="medium")

        with v_col1:
            st.markdown("### Verification Status Breakdown")
            for v in st.session_state.verifications:
                st_val = v.remediation_status.value
                badge_class = (
                    "status-fixed"
                    if st_val in ("FIXED", "FIXED_VERIFIED")
                    else "status-crit"
                    if st_val == "STILL_PRESENT"
                    else "status-med"
                )
                st.markdown(
                    f"""
                    <div class="workbench-panel" style="padding: 12px 16px; margin-bottom: 8px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 4px;">
                            <span class="status-badge {badge_class}">{st_val}</span>
                            <span class="tech-tag">{v.rule_id}</span>
                        </div>
                        <div style="font-weight: 600; color: var(--cs-text-strong); font-size: 13px;">{v.rule_name}</div>
                        <div style="font-size: 11px; color: var(--cs-text-muted); font-family: 'SFMono-Regular', Menlo, Consolas, monospace;">{v.resource_address}</div>
                        <div style="font-size: 12px; color: var(--cs-text); margin-top: 4px;">{v.explanation}</div>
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
# TAB 7: ASSESSMENT HISTORY & REPORTS
# =============================================================================
with tabs[6]:
    st.markdown(
        """
        <div class="panel-header">
            <div class="panel-title">Assessment History & Reports</div>
            <div class="panel-subtitle">
                Security Assessment Deliverables & Scan History &bull; Export complete JSON, XSS-safe styled HTML, and CSV deliverables. Audit past scans and track technical finding triage status.
            </div>
        </div>
        """,
        unsafe_allow_html=True,
    )

    if is_hosted:
        st.markdown(
            """
            <div style="background: var(--cs-surface-raised); border: 1px solid var(--cs-border); border-radius: var(--cs-radius-sm); padding: 10px 14px; margin-bottom: 14px; font-size: 12px; color: var(--cs-text-secondary);">
                <b>Note:</b> CloudSentry is running in <b>Hosted Public Mode</b>. Scan records and findings are maintained in an ephemeral in-memory session database and will be reset when your browser session ends.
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
        metadata={
            "session": "Interactive Analyst Session",
            "workspace": active_ws.get("name"),
        },
    )
    json_output = json_reporter.to_json_string(report_dict)

    html_reporter = HTMLReporter()
    html_output = html_reporter.generate_html(
        terraform_findings=st.session_state.tf_findings,
        detection_alerts=st.session_state.ct_alerts,
        correlated_findings=correlated,
        verifications=st.session_state.verifications,
    )

    csv_output = CSVReporter.generate_findings_csv(st.session_state.tf_findings)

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

    c_rep1, c_rep2, c_rep3 = st.columns(3)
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
    with c_rep3:
        st.download_button(
            label="Download CSV Findings Export",
            data=csv_output,
            file_name="cloudsentry_findings.csv",
            mime="text/csv",
            use_container_width=True,
        )

    # Scan History Table from DB
    st.markdown("---")
    st.markdown("### Workspace Scan History")
    all_workspace_scans = db.list_scans(
        workspace_id=st.session_state.active_workspace_id
    )
    user_workspace_scans = [s for s in all_workspace_scans if is_user_scan(s)]
    internal_workspace_scans = [s for s in all_workspace_scans if not is_user_scan(s)]

    if internal_workspace_scans:
        show_internal_hist = st.checkbox(
            "Include internal validation records",
            value=False,
            key="hist_show_internal_records",
        )
        scans_list = all_workspace_scans if show_internal_hist else user_workspace_scans
    else:
        scans_list = user_workspace_scans

    if scans_list:
        scan_table_data = [
            {
                "Scan ID": s["id"],
                "Timestamp (UTC)": s["created_at"][:19],
                "Type": s["scan_type"],
                "Source": s.get("input_source", "UPLOAD"),
                "Items Processed": s.get("processed_count", 0),
                "Findings Found": s.get("findings_count", 0),
                "Status": s.get("status", "COMPLETED"),
            }
            for s in scans_list
        ]
        st.dataframe(scan_table_data, use_container_width=True)
    else:
        st.info("No assessments recorded for this workspace yet.")

    # Historical Scan Comparison
    if len(scans_list) >= 2:
        with st.expander("🔄 Compare Scans Over Time", expanded=False):
            st.markdown(
                "Select two historical assessments to compare security findings and track remediation progress:"
            )
            col_cmp1, col_cmp2 = st.columns(2)
            scan_options = [s["id"] for s in scans_list]
            scan_labels = {
                s["id"]: f"{s['id']} ({s['created_at'][:19]} - {s['scan_type']})"
                for s in scans_list
            }
            with col_cmp1:
                base_scan_id = st.selectbox(
                    "Baseline Scan (Earlier)",
                    options=scan_options,
                    index=min(1, len(scan_options) - 1),
                    format_func=lambda x: scan_labels.get(x, x),
                    key="cmp_base_scan",
                )
            with col_cmp2:
                target_scan_id = st.selectbox(
                    "Comparison Scan (Later)",
                    options=scan_options,
                    index=0,
                    format_func=lambda x: scan_labels.get(x, x),
                    key="cmp_target_scan",
                )

            if base_scan_id and target_scan_id:
                try:
                    cmp_res = MultiReporter.compare_scans(
                        db, base_scan_id, target_scan_id
                    )
                    c_m1, c_m2, c_m3 = st.columns(3)
                    with c_m1:
                        st.metric(
                            "Resolved Findings",
                            len(cmp_res.get("resolved_findings", [])),
                        )
                    with c_m2:
                        st.metric(
                            "New Findings",
                            len(cmp_res.get("new_findings", [])),
                        )
                    with c_m3:
                        st.metric(
                            "Persistent Findings",
                            len(cmp_res.get("persistent_findings", [])),
                        )
                except Exception as e:
                    st.caption(f"Comparison note: {e}")

    # Finding Triage & Status Review
    with st.expander("📋 Finding Triage & Status Review", expanded=False):
        stored_findings = db.get_findings(st.session_state.active_workspace_id)
        if stored_findings:
            st.markdown(
                f"**Tracked Findings in '{active_ws.get('name')}' ({len(stored_findings)}):**"
            )
            f_options = [f["fingerprint"] for f in stored_findings]
            f_labels = {
                f[
                    "fingerprint"
                ]: f"[{f['severity']}] {f['rule_id']} - {f['resource_address']} ({f['status']})"
                for f in stored_findings
            }

            selected_fp = st.selectbox(
                "Select finding to review:",
                options=f_options,
                format_func=lambda x: f_labels.get(x, x),
            )
            sel_f = next(
                (f for f in stored_findings if f["fingerprint"] == selected_fp), None
            )

            if sel_f:
                c_stat1, c_stat2 = st.columns(2)
                with c_stat1:
                    new_status = st.selectbox(
                        "Technical Finding Status",
                        [
                            "OPEN",
                            "IN_PROGRESS",
                            "ACCEPTED_RISK",
                            "FIXED_VERIFIED",
                            "REOPENED",
                        ],
                        index=[
                            "OPEN",
                            "IN_PROGRESS",
                            "ACCEPTED_RISK",
                            "FIXED_VERIFIED",
                            "REOPENED",
                        ].index(sel_f["status"]),
                    )
                    risk_reason = st.text_input(
                        "Risk Acceptance Justification (if applicable)",
                        value=sel_f.get("accepted_risk_reason") or "",
                    )
                with c_stat2:
                    new_notes = st.text_area(
                        "Security Analyst Investigation Notes",
                        placeholder="Document triage assessment or verification notes...",
                    )

                if st.button("Update Finding Triage Status", type="primary"):
                    db.update_finding_status(
                        workspace_id=st.session_state.active_workspace_id,
                        fingerprint=selected_fp,
                        new_status=new_status,
                        notes=new_notes if new_notes.strip() else None,
                        owner="security-analyst",
                        accepted_risk_reason=risk_reason
                        if risk_reason.strip()
                        else None,
                    )
                    st.success("Finding triage status updated!")
                    st.rerun()

                # Audit History
                hist = db.get_finding_history(
                    st.session_state.active_workspace_id, selected_fp
                )
                if hist:
                    st.markdown("##### Status Transition Audit History")
                    for h in hist:
                        st.caption(
                            f"[{h['created_at'][:19]}] {h.get('old_status') or 'NEW'} -> **{h['new_status']}**: {h.get('notes') or ''}"
                        )
        else:
            st.info(
                "No persistent findings stored in this workspace yet. Run a scan to sync findings."
            )

    # Workspace Assessment Report HTML
    with st.expander("📑 Workspace Comprehensive Posture Deliverable", expanded=False):
        findings_list = db.get_findings(st.session_state.active_workspace_id)
        ws_report_html = MultiReporter.generate_workspace_assessment_html(
            workspace=active_ws,
            scans=scans_list,
            findings=findings_list,
            verifications=db.list_verifications(st.session_state.active_workspace_id),
        )
        st.download_button(
            label="Download Complete Workspace Report (HTML)",
            data=ws_report_html,
            file_name=f"{active_ws.get('name').lower().replace(' ', '_')}_assessment.html",
            mime="text/html",
        )

    st.markdown("---")
    st.markdown("### Report JSON Preview")
    st.json(report_dict)
