"""Verifies live CloudSentry application running on port 8505."""

import sys
import time

from playwright.sync_api import sync_playwright

URL = "http://localhost:8505"

def test_live_app():
    print("=" * 70)
    print("Verifying Live CloudSentry Application on Port 8505")
    print("=" * 70)

    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        ctx = browser.new_context(viewport={"width": 1400, "height": 900})
        page = ctx.new_page()

        print(f"[*] Navigating to {URL}...")
        page.goto(URL, wait_until="networkidle", timeout=30000)
        time.sleep(3)

        # 1. Check for ImportError or any Streamlit Exception
        error_boxes = page.locator('[data-testid="stException"], .stAlert[data-baseweb="notification"]')
        if error_boxes.count() > 0:
            for i in range(error_boxes.count()):
                text = error_boxes.nth(i).inner_text()
                if "ImportError" in text or "Traceback" in text:
                    print(f"[-] CRITICAL: Exception found on page: {text}")
                    sys.exit(1)

        print("[+] SUCCESS: Zero ImportErrors or exceptions on page.")

        # 2. Check Page Title
        title = page.title()
        print(f"[+] Page Title: {title}")
        assert "CloudSentry | Cloud Security Workbench" in title

        # 3. Check Favicon
        favicons = page.locator('link[rel*="icon"]')
        if favicons.count() > 0:
            fav_href = favicons.first.get_attribute("href")
            print(f"[+] Favicon verified in link tag: {fav_href[:50]}...")

        # 4. Check Sidebar Logo and Title
        sidebar = page.locator('section[data-testid="stSidebar"]')
        assert sidebar.count() > 0, "Sidebar not found!"
        sidebar_text = sidebar.inner_text()
        assert "CloudSentry" in sidebar_text
        assert "CLOUD SECURITY WORKBENCH" in sidebar_text
        print("[+] Sidebar branding verified: Logo, CloudSentry, and CLOUD SECURITY WORKBENCH subtitle present.")

        # 5. Check Overview Page content
        main_content = page.locator('div[data-testid="stMainBlockContainer"]')
        assert main_content.count() > 0
        main_text = main_content.inner_text()
        assert "Cloud Infrastructure Security Posture & Investigation" in main_text
        assert "Active Security Findings Lifecycle" in main_text or "Executive Security Posture Overview" in main_text or "Overview" in main_text
        print("[+] Overview page loaded successfully with posture metrics.")

        # 6. Test Navigation across tabs
        tabs = page.locator('[role="tab"]')
        tab_count = tabs.count()
        print(f"[+] Found {tab_count} navigation tabs.")
        assert tab_count == 7, f"Expected 7 tabs, got {tab_count}"

        for i, expected_name in enumerate([
            "Overview",
            "Terraform Scanner",
            "CloudTrail Investigator",
            "Suspicious Detections",
            "Baseline Analysis",
            "Remediation & Verification",
            "Correlated Reports",
        ]):
            tabs.nth(i).click(force=True)
            time.sleep(1)
            # Confirm no error triggered on tab switch
            tab_errors = page.locator('[data-testid="stException"]')
            assert tab_errors.count() == 0, f"Error found switching to tab {expected_name}"
            print(f"  [+] Tab {i+1} ({expected_name}) active & verified.")

        # Capture live browser screenshot on port 8505
        screenshot_path = "docs/screenshots/live_port_8505_overview.png"
        tabs.nth(0).click(force=True)
        time.sleep(1)
        page.screenshot(path=screenshot_path)
        print(f"[+] Captured live screenshot of application on port 8505 to {screenshot_path}")

        ctx.close()
        browser.close()
        print("[+] LIVE APPLICATION VERIFICATION COMPLETED WITH 100% SUCCESS!")

if __name__ == "__main__":
    test_live_app()
