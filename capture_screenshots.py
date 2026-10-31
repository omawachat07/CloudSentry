"""Captures screenshots of the Streamlit application using Playwright."""
import subprocess
import sys
import time
from pathlib import Path
from playwright.sync_api import sync_playwright

SCREENSHOTS_DIR = Path(__file__).resolve().parent / "docs" / "screenshots"
SCREENSHOTS_DIR.mkdir(parents=True, exist_ok=True)

PORT = 8599
URL = f"http://localhost:{PORT}"

def main():
    print(f"Starting Streamlit app on port {PORT}...")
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
        cwd=str(Path(__file__).resolve().parent),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        # Wait for Streamlit to initialize
        time.sleep(6)
        print(f"Connecting to {URL} via Playwright...")
        with sync_playwright() as p:
            browser = p.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1400, "height": 900})
            page.goto(URL, wait_until="networkidle", timeout=30000)
            time.sleep(3)

            # Overview screenshot
            print("Capturing overview.png...")
            page.screenshot(path=str(SCREENSHOTS_DIR / "overview.png"))

            # Tab: Terraform Scanner
            print("Capturing terraform_scanner.png...")
            tabs = page.locator('button[data-baseweb="tab"]')
            if tabs.count() >= 2:
                tabs.nth(1).click()
                time.sleep(1.5)
                page.screenshot(path=str(SCREENSHOTS_DIR / "terraform_scanner.png"))

            # Tab: CloudTrail Investigator
            if tabs.count() >= 3:
                tabs.nth(2).click()
                time.sleep(1.5)
                page.screenshot(path=str(SCREENSHOTS_DIR / "cloudtrail_investigator.png"))

            # Tab: Suspicious Detections
            if tabs.count() >= 4:
                tabs.nth(3).click()
                time.sleep(1.5)
                page.screenshot(path=str(SCREENSHOTS_DIR / "suspicious_detections.png"))

            # Tab: Remediation & Verification
            if tabs.count() >= 6:
                tabs.nth(5).click()
                time.sleep(1.5)
                page.screenshot(path=str(SCREENSHOTS_DIR / "remediation_verification.png"))

            browser.close()
            print("Screenshots captured successfully!")
    finally:
        proc.terminate()
        proc.wait(timeout=5)

if __name__ == "__main__":
    main()
