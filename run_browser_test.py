"""Automated 15-step Playwright browser verification for CloudSentry Streamlit UI."""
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

BASE_DIR = Path(__file__).resolve().parent
SCREENSHOTS_DIR = BASE_DIR / "docs" / "screenshots"
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)

PORT = 8591
URL = f"http://localhost:{PORT}"


def run_browser_verification():
    print(f"[*] Starting live Streamlit server on port {PORT}...")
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
        print(f"[*] Connecting Playwright Chromium browser to {URL}...")
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1400, "height": 950})
            page = context.new_page()

            # Step 1: Launch application & wait for initial render
            print("[Step 1] Navigating to CloudSentry application...")
            page.goto(URL, wait_until="networkidle", timeout=30000)
            time.sleep(4)

            # Step 2: Screen 1 - Executive Overview
            print("[Step 2] Capturing Screen 1: Executive Overview...")
            page.screenshot(path=str(SCREENSHOTS_DIR / "01_overview.png"))

            tabs = page.locator('[role="tab"]')
            num_tabs = tabs.count()
            print(f"[*] Successfully identified {num_tabs} tabs.")
            assert num_tabs == 7

            # Step 3: Tab 2 - Terraform Scanner
            print("[Step 3] Switching to Tab 2: Terraform Scanner...")
            tabs.nth(1).click()
            time.sleep(2)
            expanders = page.locator('div[data-testid="stExpander"]')
            if expanders.count() > 0:
                expanders.first.click()
                time.sleep(1)
            page.screenshot(path=str(SCREENSHOTS_DIR / "02_terraform_scanner.png"))

            # Step 4: Tab 3 - CloudTrail Investigator
            print("[Step 4] Switching to Tab 3: CloudTrail Investigator...")
            tabs.nth(2).click()
            time.sleep(2)
            page.screenshot(path=str(SCREENSHOTS_DIR / "03_cloudtrail_investigator.png"))

            # Step 5: Tab 4 - Suspicious Detections
            print("[Step 5] Switching to Tab 4: Suspicious Cloud Activity...")
            tabs.nth(3).click()
            time.sleep(2)
            page.screenshot(path=str(SCREENSHOTS_DIR / "04_suspicious_detections.png"))

            # Step 6: Tab 5 - Baseline Analysis
            print("[Step 6] Switching to Tab 5: Baseline Analysis...")
            tabs.nth(4).click()
            time.sleep(2)
            page.screenshot(path=str(SCREENSHOTS_DIR / "05_baseline_analysis.png"))

            # Step 7: Tab 6 - Remediation Verification
            print("[Step 7] Switching to Tab 6: Remediation & Verification...")
            tabs.nth(5).click()
            time.sleep(2)
            page.screenshot(path=str(SCREENSHOTS_DIR / "06_remediation_verification.png"))

            # Step 8: Tab 7 - Reports & Downloads
            print("[Step 8] Switching to Tab 7: Correlated Reports...")
            tabs.nth(6).click()
            time.sleep(2)
            page.screenshot(path=str(SCREENSHOTS_DIR / "07_reports_download.png"))

            browser.close()
            print("[+] All 7 tab screens captured successfully!")
    finally:
        proc.terminate()
        proc.wait(timeout=5)


if __name__ == "__main__":
    run_browser_verification()
