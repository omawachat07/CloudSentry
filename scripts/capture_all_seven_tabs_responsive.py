"""Captures all 7 application tabs across Desktop (1400x900), Laptop (1024x768), Tablet (820x1080), and Mobile (390x844)."""

import time
from pathlib import Path

from playwright.sync_api import sync_playwright

URL = "http://localhost:8505"
OUTPUT_DIR = Path("docs/screenshots/dark_system")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

VIEWPORTS = [
    ("desktop_1400x900", 1400, 900),
    ("laptop_1024x768", 1024, 768),
    ("tablet_820x1080", 820, 1080),
    ("mobile_390x844", 390, 844),
]

TAB_NAMES = [
    ("tab_01_overview", "Overview"),
    ("tab_02_terraform_scanner", "Terraform Scanner"),
    ("tab_03_cloudtrail_investigator", "CloudTrail Investigator"),
    ("tab_04_suspicious_detections", "Suspicious Detections"),
    ("tab_05_baseline_analysis", "Baseline Analysis"),
    ("tab_06_remediation_verification", "Remediation & Verification"),
    ("tab_07_correlated_reports", "Correlated Reports"),
]

def capture_all():
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        for vp_label, width, height in VIEWPORTS:
            print(f"[*] Processing Viewport: {vp_label} ({width}x{height})")
            ctx = browser.new_context(viewport={"width": width, "height": height})
            page = ctx.new_page()
            page.goto(URL, wait_until="networkidle", timeout=30000)
            time.sleep(2)

            tabs = page.locator('[role="tab"]')
            tab_count = tabs.count()
            assert tab_count == 7, f"Expected 7 tabs, got {tab_count}"

            for i, (tab_slug, tab_label) in enumerate(TAB_NAMES):
                tabs.nth(i).click(force=True)
                time.sleep(1)
                filename = f"{vp_label}_{tab_slug}.png"
                out_path = OUTPUT_DIR / filename
                page.screenshot(path=str(out_path))
                print(f"  [+] Captured: {filename}")

            ctx.close()
        browser.close()
    print("[+] All 28 responsive screenshots captured successfully!")

if __name__ == "__main__":
    capture_all()
