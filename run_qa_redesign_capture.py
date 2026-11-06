"""Dedicated QA capture script for CloudSentry redesign at required resolutions:
- Desktop: 1400x900
- Tablet: 820x1080
- Mobile: 390x844
"""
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
QA_AFTER_DIR = SCREENSHOTS_DIR / "qa_after"
QA_AFTER_DIR.mkdir(parents=True, exist_ok=True)

PORT = 8594
URL = f"http://localhost:{PORT}"


def main():
    print("=" * 70)
    print("CloudSentry — Capturing QA Redesign Screenshots")
    print("=" * 70)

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
            # Desktop View (1400 x 900) - All 7 Tabs
            # -------------------------------------------------------------
            print("\n[*] Capturing Desktop (1400 x 900) views...")
            context_desktop = browser.new_context(viewport={"width": 1400, "height": 900})
            page = context_desktop.new_page()
            page.goto(URL, wait_until="networkidle", timeout=30000)
            time.sleep(3)

            # Load demo scenario
            demo_btn = page.locator('button:has-text("Load \'Operation Exposed Cloud\'")')
            if demo_btn.count() > 0:
                demo_btn.click()
                time.sleep(3)

            tabs = page.locator('[role="tab"]')

            # Tab 1: Overview
            page.screenshot(path=str(QA_AFTER_DIR / "desktop_01_overview.png"))
            page.screenshot(path=str(SCREENSHOTS_DIR / "01_overview.png"))
            print("  [+] Desktop Tab 1: Overview captured")

            # Tab 2: Terraform Scanner
            tabs.nth(1).click()
            time.sleep(2)
            page.screenshot(path=str(QA_AFTER_DIR / "desktop_02_terraform_scanner.png"))
            page.screenshot(path=str(SCREENSHOTS_DIR / "02_terraform_scanner.png"))
            print("  [+] Desktop Tab 2: Terraform Scanner captured")

            # Tab 3: CloudTrail Investigator
            tabs.nth(2).click()
            time.sleep(2)
            page.screenshot(path=str(QA_AFTER_DIR / "desktop_03_cloudtrail_investigator.png"))
            page.screenshot(path=str(SCREENSHOTS_DIR / "03_cloudtrail_investigator.png"))
            print("  [+] Desktop Tab 3: CloudTrail Investigator captured")

            # Tab 4: Suspicious Detections
            tabs.nth(3).click()
            time.sleep(2)
            page.screenshot(path=str(QA_AFTER_DIR / "desktop_04_suspicious_detections.png"))
            page.screenshot(path=str(SCREENSHOTS_DIR / "04_suspicious_detections.png"))
            print("  [+] Desktop Tab 4: Suspicious Detections captured")

            # Tab 5: Baseline Analysis
            tabs.nth(4).click()
            time.sleep(2)
            page.screenshot(path=str(QA_AFTER_DIR / "desktop_05_baseline_analysis.png"))
            page.screenshot(path=str(SCREENSHOTS_DIR / "05_baseline_analysis.png"))
            print("  [+] Desktop Tab 5: Baseline Analysis captured")

            # Tab 6: Remediation & Verification
            tabs.nth(5).click()
            time.sleep(2)
            page.screenshot(path=str(QA_AFTER_DIR / "desktop_06_remediation_verification.png"))
            page.screenshot(path=str(SCREENSHOTS_DIR / "06_remediation_verification.png"))
            print("  [+] Desktop Tab 6: Remediation & Verification captured")

            # Tab 7: Correlated Reports
            tabs.nth(6).click()
            time.sleep(2)
            page.screenshot(path=str(QA_AFTER_DIR / "desktop_07_reports_deliverables.png"))
            page.screenshot(path=str(SCREENSHOTS_DIR / "07_reports_download.png"))
            print("  [+] Desktop Tab 7: Reports & Deliverables captured")

            context_desktop.close()

            # -------------------------------------------------------------
            # Tablet View (820 x 1080)
            # -------------------------------------------------------------
            print("\n[*] Capturing Tablet (820 x 1080) views...")
            context_tablet = browser.new_context(viewport={"width": 820, "height": 1080})
            page_tab = context_tablet.new_page()
            page_tab.goto(URL, wait_until="networkidle", timeout=30000)
            time.sleep(3)

            page_tab.screenshot(path=str(QA_AFTER_DIR / "tablet_01_overview.png"))
            page_tab.screenshot(path=str(SCREENSHOTS_DIR / "narrow_tablet_768x1024.png"))
            
            tabs_tab = page_tab.locator('[role="tab"]')
            tabs_tab.nth(1).click()
            time.sleep(2)
            page_tab.screenshot(path=str(QA_AFTER_DIR / "tablet_02_terraform.png"))

            tabs_tab.nth(2).click()
            time.sleep(2)
            page_tab.screenshot(path=str(QA_AFTER_DIR / "tablet_03_cloudtrail.png"))
            print("  [+] Tablet (820 x 1080) views captured successfully")
            context_tablet.close()

            # -------------------------------------------------------------
            # Mobile View (390 x 844)
            # -------------------------------------------------------------
            print("\n[*] Capturing Mobile (390 x 844) views...")
            context_mobile = browser.new_context(viewport={"width": 390, "height": 844})
            page_mob = context_mobile.new_page()
            page_mob.goto(URL, wait_until="networkidle", timeout=30000)
            time.sleep(3)

            # Close sidebar overlay on mobile if open so content is accessible
            sidebar_close = page_mob.locator('button[data-testid="stSidebarCollapseButton"]')
            if sidebar_close.count() > 0 and sidebar_close.first.is_visible():
                sidebar_close.first.click()
                time.sleep(1)

            page_mob.screenshot(path=str(QA_AFTER_DIR / "mobile_01_overview.png"))
            page_mob.screenshot(path=str(SCREENSHOTS_DIR / "narrow_mobile_390x844.png"))

            tabs_mob = page_mob.locator('[role="tab"]')
            tabs_mob.nth(1).click(force=True)
            time.sleep(2)
            page_mob.screenshot(path=str(QA_AFTER_DIR / "mobile_02_terraform.png"))
            print("  [+] Mobile (390 x 844) views captured successfully")
            context_mobile.close()

            browser.close()

        print("\n" + "=" * 70)
        print("[+] ALL QA REDESIGN SCREENSHOTS CAPTURED SUCCESSFULLY")
        print("=" * 70)

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    main()
