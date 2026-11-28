"""Import regression tests ensuring rules and catalog exports remain consistent."""

import subprocess
import sys
from pathlib import Path


def test_import_extended_detection_rules():
    """Verify that EXTENDED_DETECTION_RULES can be imported from detection.rules and detection."""
    from cloudsentry.detection import (
        ALL_DETECTION_RULES as ROOT_ALL_DETECTION_RULES,
    )
    from cloudsentry.detection import (
        EXTENDED_DETECTION_RULES as ROOT_EXTENDED_DETECTION_RULES,
    )
    from cloudsentry.detection.rules import (
        ALL_DETECTION_RULES,
        EXTENDED_DETECTION_RULES,
        DetectionRule,
    )

    assert len(ALL_DETECTION_RULES) == 7
    assert len(EXTENDED_DETECTION_RULES) == 7
    assert ROOT_ALL_DETECTION_RULES == ALL_DETECTION_RULES
    assert ROOT_EXTENDED_DETECTION_RULES == EXTENDED_DETECTION_RULES
    assert issubclass(type(EXTENDED_DETECTION_RULES[0]), DetectionRule)


def test_import_extended_terraform_rules():
    """Verify that EXTENDED_TERRAFORM_RULES can be imported from terraform.rules and terraform."""
    from cloudsentry.terraform import (
        ALL_TERRAFORM_RULES as ROOT_ALL_TERRAFORM_RULES,
    )
    from cloudsentry.terraform import (
        EXTENDED_TERRAFORM_RULES as ROOT_EXTENDED_TERRAFORM_RULES,
    )
    from cloudsentry.terraform.rules import (
        ALL_TERRAFORM_RULES,
        EXTENDED_TERRAFORM_RULES,
        TerraformRule,
    )

    assert len(ALL_TERRAFORM_RULES) == 15
    assert len(EXTENDED_TERRAFORM_RULES) == 17
    assert ROOT_ALL_TERRAFORM_RULES == ALL_TERRAFORM_RULES
    assert ROOT_EXTENDED_TERRAFORM_RULES == EXTENDED_TERRAFORM_RULES
    assert issubclass(type(EXTENDED_TERRAFORM_RULES[0]), TerraformRule)


def test_rule_catalog_import_and_complete_indexing():
    """Verify RuleCatalog imports, contains exactly 24 rules (17 preventative + 7 detective), with unique IDs."""
    from cloudsentry.rules_catalog import RuleCatalog

    catalog = RuleCatalog()
    all_rules = catalog.list_rules()

    # Rule counts
    assert len(all_rules) == 24
    preventative_rules = catalog.list_rules(rule_type="PREVENTATIVE_IAC")
    detective_rules = catalog.list_rules(rule_type="DETECTIVE_CLOUDTRAIL")

    assert len(preventative_rules) == 17
    assert len(detective_rules) == 7

    # Uniqueness check
    rule_ids = [r.rule_id for r in all_rules]
    unique_rule_ids = set(rule_ids)
    assert len(rule_ids) == len(unique_rule_ids), (
        f"Duplicate rule IDs detected: {[x for x in rule_ids if rule_ids.count(x) > 1]}"
    )

    # Verify expected rule ID prefixes
    assert all(r.rule_id.startswith("CS-TF-") for r in preventative_rules)
    assert all(r.rule_id.startswith("CS-CT-") for r in detective_rules)

    # Verify each rule has non-empty metadata
    for r in all_rules:
        assert r.rule_id
        assert r.rule_name
        assert r.description
        assert r.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")
        assert r.remediation_guidance


def test_streamlit_app_import_without_error():
    """Verify app.streamlit_app can be imported directly without ImportError."""
    res = subprocess.run(
        [
            sys.executable,
            "-c",
            "import app.streamlit_app; print('APP_STARTUP_SUCCESS')",
        ],
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0
    assert "APP_STARTUP_SUCCESS" in res.stdout
    assert "ImportError" not in res.stderr


def test_streamlit_app_subfolder_execution():
    """Verify app/streamlit_app.py can be loaded even when executed from app/ directory without repo root in PYTHONPATH."""
    app_dir = Path(__file__).resolve().parent.parent / "app"
    code = (
        "import sys\n"
        "from pathlib import Path\n"
        "# Ensure parent repo directory is not initially on sys.path\n"
        "parent = str(Path('.').resolve().parent)\n"
        "sys.path = [p for p in sys.path if p != parent]\n"
        "import streamlit_app\n"
        "print('SUBFOLDER_APP_SUCCESS')\n"
    )
    res = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(app_dir),
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, f"Subfolder execution failed: {res.stderr}"
    assert "SUBFOLDER_APP_SUCCESS" in res.stdout


def test_root_streamlit_app_entrypoint():
    """Verify root streamlit_app.py exists and can be invoked."""
    root_dir = Path(__file__).resolve().parent.parent
    code = (
        "import sys\n"
        "from pathlib import Path\n"
        "import streamlit_app\n"
        "print('ROOT_APP_SUCCESS')\n"
    )
    res = subprocess.run(
        [sys.executable, "-c", code],
        cwd=str(root_dir),
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, f"Root execution failed: {res.stderr}"
    assert "ROOT_APP_SUCCESS" in res.stdout
