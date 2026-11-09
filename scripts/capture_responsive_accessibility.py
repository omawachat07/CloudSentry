"""Captures responsive screenshots across Desktop, Laptop, Tablet, and Mobile viewports."""

from pathlib import Path
import time
from playwright.sync_api import sync_playwright

URL = "http://localhost:8505"
OUTPUT_DIR = Path("docs/screenshots/responsive_audit")
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

VIEWPORTS = [
    ("desktop_1400x900", 1400, 900),
    ("laptop_1024x768", 1024, 768),
    ("tablet_820x1080", 820, 1080),
    ("mobile_390x844", 390, 844),
]

def capture_responsive():
    with sync_playwright() as p:
        browser = p.chromium.launch(headless=True)
        for label, width, height in VIEWPORTS:
            ctx = browser.new_context(viewport={"width": width, "height": height})
            page = ctx.new_page()
            print(f"[*] Capturing viewport {label} ({width}x{height})...")
            page.goto(URL, wait_until="networkidle", timeout=30000)
            time.sleep(2)
            
            # Overview capture
            out_file = OUTPUT_DIR / f"{label}_overview.png"
            page.screenshot(path=str(out_file))
            print(f"  [+] Saved {out_file}")

            # Capture Terraform Scanner tab as well
            tabs = page.locator('[role="tab"]')
            if tabs.count() >= 2:
                tabs.nth(1).click(force=True)
                time.sleep(1)
                tf_file = OUTPUT_DIR / f"{label}_terraform.png"
                page.screenshot(path=str(tf_file))
                print(f"  [+] Saved {tf_file}")

            ctx.close()
        browser.close()
    print("[+] All responsive captures complete!")

if __name__ == "__main__":
    capture_responsive()
