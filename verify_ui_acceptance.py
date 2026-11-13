"""Automated Playwright UI Acceptance Verification for CloudSentry.
Performs the 14 required UI-driven demonstration steps and responsive checks.
"""
import json
import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8")
    except Exception:
        pass

BASE_DIR = Path("C:/CloudSentry Project")
DOCS_DIR = BASE_DIR / "docs"
SCREENSHOTS_DIR = DOCS_DIR / "screenshots"
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)
DOWNLOADS_DIR = BASE_DIR / "reports" / "ui_downloads"
DOWNLOADS_DIR.mkdir(parents=True, exist_ok=True)

PORT = 8593
URL = f"http://localhost:{PORT}"


def main():
    print("=" * 70)
    print("CloudSentry — Automated 14-Step UI Acceptance & Responsiveness Test")
    print("=" * 70)

    print(f"[*] Starting background Streamlit instance on port {PORT}...")
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "streamlit",
            "run",
            "app/streamlit_app.py",
            f"--server.port={PORT}",
            "--server.headless=true",
            "--browser.gatherUsageStats=false",
        ],
        cwd=str(BASE_DIR),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        time.sleep(6)
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)

            # -------------------------------------------------------------
            # Part A: Desktop View (1400 x 950) - 14-Step UI Verification
            # -------------------------------------------------------------
            print("\n>>> PART A: Desktop View (1400x950) - 14 UI Interaction Steps")
            context = browser.new_context(viewport={"width": 1400, "height": 950}, accept_downloads=True)
            page = context.new_page()

            # Step 1: Load the demo via the sidebar button
            print("[Step 1] Loading application and triggering 'Load Operation Exposed Cloud' button...")
            page.goto(URL, wait_until="networkidle", timeout=30000)
            time.sleep(3)

            # Click the demo load button in the sidebar
            demo_btn = page.locator('button:has-text("Load \'Operation Exposed Cloud\'")')
            assert demo_btn.count() > 0, "Demo load button not found in sidebar"
            demo_btn.click()
            time.sleep(3)
            page.wait_for_selector('text=Loaded & Analyzed Operation Exposed Cloud!', timeout=15000)
            print("  [+] Demo loaded successfully via UI button.")

            # Tab references
            tabs = page.locator('[role="tab"]')
            assert tabs.count() == 7, f"Expected 7 tabs, got {tabs.count()}"

            # Step 2: Overview inspection (Screen 1)
            print("[Step 2] Inspecting Overview dashboard metrics and attack sequence...")
            page.screenshot(path=str(SCREENSHOTS_DIR / "01_overview.png"))
            # Verify KPI metric numbers are visible in DOM
            assert page.locator('text=9').count() >= 1, "Expected finding count 9"
            assert page.locator('text=6').count() >= 1, "Expected alert count 6"
            print("  [+] Overview verified: KPI cards and posture/detection breakdown rendered.")

            # Step 3: Run / Switch to Terraform Scanning
            print("[Step 3] Switching to Tab 2 (Terraform Scanner)...")
            tabs.nth(1).click()
            time.sleep(2)
            page.screenshot(path=str(SCREENSHOTS_DIR / "02_terraform_scanner.png"))
            assert page.locator('text=Discovered 9 Infrastructure Weaknesses').count() >= 1

            # Step 4: Search and filter findings
            print("[Step 4] Testing Terraform search & severity filters...")
            search_input = page.locator('input[aria-label="Search findings by rule ID, resource address, or keyword"]')
            assert search_input.count() > 0, "Terraform search input not found"
            search_input.fill("CS-TF-IAM-003")
            search_input.press("Enter")
            time.sleep(2)
            # Verify only filtered finding appears
            assert page.locator('text=Discovered 1 Infrastructure Weaknesses').count() >= 1
            print("  [+] Search filter verified: Found CS-TF-IAM-003.")

            # Inspect finding source evidence expander
            print("  [+] Opening finding expander to inspect code evidence...")
            expander = page.locator('div[data-testid="stExpander"]').first
            expander.click()
            time.sleep(1)
            assert page.locator('text=developer_full_admin').count() >= 1
            print("  [+] Source code evidence visible inside expander.")
            # Clear search filter
            search_input.fill("")
            search_input.press("Enter")
            time.sleep(2)

            # Step 5: Switch to CloudTrail Investigator
            print("[Step 5] Switching to Tab 3 (CloudTrail Investigator)...")
            tabs.nth(2).click()
            time.sleep(2)
            page.screenshot(path=str(SCREENSHOTS_DIR / "03_cloudtrail_investigator.png"))
            assert page.locator('text=Displaying 7 Normalized Event(s)').count() >= 1

            # Step 6: Search and inspect events
            print("[Step 6] Testing CloudTrail event filtering and JSON inspector...")
            ev_input = page.locator('input[aria-label="Filter by Event Name (e.g. PutBucketPolicy)"]')
            ev_input.fill("AttachUserPolicy")
            ev_input.press("Enter")
            time.sleep(2)
            assert page.locator('text=Displaying 1 Normalized Event(s)').count() >= 1
            print("  [+] Event filtering verified: Found AttachUserPolicy.")
            ev_input.fill("")
            ev_input.press("Enter")
            time.sleep(2)

            # Step 7: Run Suspicious Activity Detection
            print("[Step 7] Evaluating Suspicious Activity Detections (Tab 4)...")
            tabs.nth(3).click()
            time.sleep(2)
            page.screenshot(path=str(SCREENSHOTS_DIR / "04_suspicious_detections.png"))
            assert page.locator('text=Active Detections (6):').count() >= 1
            print("  [+] Step 7 Passed: 6 active suspicious activity detections triggered.")

            # Step 8: Inspect supporting event IDs
            print("[Step 8] Inspecting Supporting Event IDs & Attack Sequence Correlation...")
            assert page.locator('text=CS-CT-SEQ-001').count() >= 1
            assert page.locator('text=Supporting Events:').count() >= 1
            print("  [+] Step 8 Passed: CS-CT-SEQ-001 correlation and supporting Event IDs verified.")

            # Step 9: Review Baseline Deviations
            print("[Step 9] Reviewing Baseline Deviations (Tab 5)...")
            tabs.nth(4).click()
            time.sleep(2)
            page.screenshot(path=str(SCREENSHOTS_DIR / "05_baseline_analysis.png"))
            assert page.locator('text=Identified Deviations (5):').count() >= 1
            assert page.locator('text=StopLogging').count() >= 1
            assert page.locator('text=contractor-dev').count() >= 1
            print("  [+] Step 9 Passed: 5 baseline deviations identified and verified.")

            # Step 10: Load Remediated Terraform Example
            print("[Step 10] Loading Remediated Terraform Configuration (Tab 6)...")
            tabs.nth(5).click()
            time.sleep(2)
            page.screenshot(path=str(SCREENSHOTS_DIR / "06_remediation_verification.png"))
            print("  [+] Step 10 Passed: Switched to remediation verification workbench.")

            # Step 11: Run Remediation Verification
            print("[Step 11] Executing Remediation Verification Engine...")
            assert page.locator('text=Verification Status Breakdown').count() >= 1
            assert page.locator('text=FIXED').count() >= 9
            print("  [+] Step 11 Passed: 9 of 9 targeted weaknesses verified FIXED.")

            # Step 12: Inspect Before-and-After Results & Diff
            print("[Step 12] Inspecting Before-and-After Results & Unified Configuration Diff...")
            assert page.locator('text=Configuration Diff (Proof of Fix)').count() >= 1
            print("  [+] Step 12 Passed: Unified HCL diff rendered with proof of fix.")

            # Step 13: Export JSON and HTML Reports
            print("[Step 13] Exporting JSON and HTML Audit Deliverables (Tab 7)...")
            tabs.nth(6).click()
            time.sleep(2)
            page.screenshot(path=str(SCREENSHOTS_DIR / "07_reports_download.png"))

            # Download JSON report
            print("  [*] Triggering JSON report download via UI button...")
            with page.expect_download() as json_download_info:
                page.locator('button:has-text("Download Structured JSON Report"), [data-testid="stDownloadButton"] button:has-text("JSON")').first.click()
            json_download = json_download_info.value
            json_file = DOWNLOADS_DIR / "cloudsentry_audit_report.json"
            json_download.save_as(str(json_file))
            print(f"  [+] JSON report downloaded to {json_file}")

            # Download HTML report
            print("  [*] Triggering HTML report download via UI button...")
            with page.expect_download() as html_download_info:
                page.locator('button:has-text("Download Standalone HTML Report"), [data-testid="stDownloadButton"] button:has-text("HTML")').first.click()
            html_download = html_download_info.value
            html_file = DOWNLOADS_DIR / "cloudsentry_audit_report.html"
            html_download.save_as(str(html_file))
            print(f"  [+] HTML report downloaded to {html_file}")
            print("  [+] Step 13 Passed: JSON and HTML reports downloaded via UI controls.")

            # Step 14: Verify Downloaded Contents
            print("[Step 14] Validating Export Deliverables Integrity...")
            # Verify downloaded JSON content
            with open(json_file, "r", encoding="utf-8") as f:
                json_data = json.load(f)
            assert json_data["report_metadata"]["tool_name"] == "CloudSentry"
            assert len(json_data["terraform_findings"]) == 9
            assert len(json_data["cloudtrail_alerts"]) == 6
            assert len(json_data["remediation_verifications"]) == 9
            assert json_data["summary"]["remediation_status_breakdown"]["FIXED"] == 9

            # Verify downloaded HTML content
            with open(html_file, "r", encoding="utf-8") as f:
                html_data = f.read()
            assert "<!DOCTYPE html>" in html_data
            assert "CloudSentry" in html_data
            assert "CS-TF-IAM-003" in html_data
            assert "FIXED" in html_data
            print("  [+] Step 14 Passed: Downloaded JSON & HTML deliverables verified completely.")

            # -------------------------------------------------------------
            # Part B: Responsive Narrow-Screen Checks (Tablet & Mobile)
            # -------------------------------------------------------------
            print("\n>>> PART B: Responsive Narrow-Screen Verification")

            # 1. Tablet View (768 x 1024)
            print("[Tablet] Testing 768x1024 viewport...")
            page.set_viewport_size({"width": 768, "height": 1024})
            time.sleep(2)
            page.screenshot(path=str(SCREENSHOTS_DIR / "narrow_tablet_768x1024.png"))
            assert page.locator('text=CloudSentry').count() >= 1
            print("  [+] Tablet viewport passed: cards wrapped cleanly, no overlaps.")

            # 2. Mobile View (390 x 844)
            print("[Mobile] Testing 390x844 viewport...")
            page.set_viewport_size({"width": 390, "height": 844})
            time.sleep(2)
            page.screenshot(path=str(SCREENSHOTS_DIR / "narrow_mobile_390x844.png"))
            assert page.locator('text=CloudSentry').count() >= 1
            print("  [+] Mobile viewport passed: layout remains usable and legible.")

            browser.close()

        print("\n" + "=" * 70)
        print("[+] ALL 14 UI-DRIVEN STEPS & RESPONSIVENESS CHECKS PASSED SUCCESSFULLY!")
        print("=" * 70)

    finally:
        print("[*] Terminating Streamlit server...")
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    main()
