"""Headless automated UI tests for Streamlit application using AppTest."""

from pathlib import Path
from streamlit.testing.v1 import AppTest


def test_streamlit_app_renders_and_executes():
    app_path = Path(__file__).resolve().parent.parent / "app" / "streamlit_app.py"
    at = AppTest.from_file(str(app_path))
    at.run(timeout=15)

    # Verify no unhandled exceptions in UI
    assert not at.exception

    # Verify sidebar and titles render
    assert len(at.title) >= 1
    assert "CloudSentry" in at.title[0].value

    # Verify metrics and tabs render
    assert len(at.tabs) == 9
    expected_tab_labels = [
        "Overview",
        "Terraform Scanner",
        "CloudTrail Investigator",
        "Detection Rules",
        "Baseline Analysis",
        "Remediation & Verification",
        "Scan History & Reports",
        "Demo Lab",
        "About & Diagnostics",
    ]
    actual_labels = [t.label for t in at.tabs]
    assert actual_labels == expected_tab_labels


def test_streamlit_app_quick_action_trigger():
    app_path = Path(__file__).resolve().parent.parent / "app" / "streamlit_app.py"
    at = AppTest.from_file(str(app_path))
    at.run(timeout=15)

    # Click the quick demo load button
    demo_btn = [b for b in at.sidebar.button if "Operation Exposed Cloud" in b.label]
    if demo_btn:
        demo_btn[0].click().run(timeout=15)
        assert not at.exception
    elif at.sidebar.button:
        at.sidebar.button[0].click().run(timeout=15)
        assert not at.exception
