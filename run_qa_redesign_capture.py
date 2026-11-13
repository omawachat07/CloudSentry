"""Complete responsive QA capture script for CloudSentry:
Captures all seven tabs across:
- Desktop: 1400 x 900 (Tabs 1-7)
- Tablet: 820 x 1080 (Tabs 1-7)
- Mobile: 390 x 844 (Tabs 1-7)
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

PORT = 8595
URL = f"http://localhost:{PORT}"

TAB_NAMES = [
    ("tab_01_overview", 0),
    ("tab_02_terraform_scanner", 1),
    ("tab_03_cloudtrail_investigator", 2),
    ("tab_04_suspicious_detections", 3),
    ("tab_05_baseline_analysis", 4),
    ("tab_06_remediation_verification", 5),
    ("tab_07_correlated_reports", 6),
]


def capture_all_tabs(page, prefix: str, is_mobile: bool = False):
    tabs = page.locator('[role="tab"]')
    assert tabs.count() == 7, f"Expected 7 tabs, got {tabs.count()}"

    for name, idx in TAB_NAMES:
        if idx > 0:
            tabs.nth(idx).click(force=True)
            time.sleep(1.5)
        out_path = QA_AFTER_DIR / f"{prefix}_{name}.png"
        page.screenshot(path=str(out_path))
        print(f"  [+] Captured {prefix} {name}")


def main():
    print("=" * 70)
    print("CloudSentry — Full 21-Screen Responsive QA Capture")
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
            # 1. Desktop View (1400 x 900) - Tabs 1 to 7
            # -------------------------------------------------------------
            print("\n[*] 1. Desktop View (1400 x 900)...")
            ctx_d = browser.new_context(viewport={"width": 1400, "height": 900})
            page_d = ctx_d.new_page()
            page_d.goto(URL, wait_until="networkidle", timeout=30000)
            time.sleep(3)
            # Load demo data
            demo_btn = page_d.locator('button:has-text("Load \'Operation Exposed Cloud\'")')
            if demo_btn.count() > 0:
                demo_btn.click()
                time.sleep(3)
            capture_all_tabs(page_d, "desktop")
            # Also update canonical docs/screenshots/
            page_d.locator('[role="tab"]').nth(0).click()
            time.sleep(1)
            page_d.screenshot(path=str(SCREENSHOTS_DIR / "01_overview.png"))
            ctx_d.close()

            # -------------------------------------------------------------
            # 2. Tablet View (820 x 1080) - Tabs 1 to 7
            # -------------------------------------------------------------
            print("\n[*] 2. Tablet View (820 x 1080)...")
            ctx_t = browser.new_context(viewport={"width": 820, "height": 1080})
            page_t = ctx_t.new_page()
            page_t.goto(URL, wait_until="networkidle", timeout=30000)
            time.sleep(3)
            capture_all_tabs(page_t, "tablet")
            page_t.locator('[role="tab"]').nth(0).click()
            time.sleep(1)
            page_t.screenshot(path=str(SCREENSHOTS_DIR / "narrow_tablet_768x1024.png"))
            ctx_t.close()

            # -------------------------------------------------------------
            # 3. Mobile View (390 x 844) - Tabs 1 to 7
            # -------------------------------------------------------------
            print("\n[*] 3. Mobile View (390 x 844)...")
            ctx_m = browser.new_context(viewport={"width": 390, "height": 844})
            page_m = ctx_m.new_page()
            page_m.goto(URL, wait_until="networkidle", timeout=30000)
            time.sleep(3)
            # Collapse sidebar on mobile if open
            sb_close = page_m.locator('button[data-testid="stSidebarCollapseButton"]')
            if sb_close.count() > 0 and sb_close.first.is_visible():
                sb_close.first.click()
                time.sleep(1)
            capture_all_tabs(page_m, "mobile", is_mobile=True)
            page_m.locator('[role="tab"]').nth(0).click(force=True)
            time.sleep(1)
            page_m.screenshot(path=str(SCREENSHOTS_DIR / "narrow_mobile_390x844.png"))
            ctx_m.close()

            browser.close()

        print("\n" + "=" * 70)
        print("[+] ALL 21 RESPONSIVE SCREENSHOTS CAPTURED SUCCESSFULLY")
        print("=" * 70)

    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()


if __name__ == "__main__":
    main()
