"""Captures high-resolution proof screenshots showing sidebar logo, main header, and favicon rendering."""

import subprocess
import sys
import time
from pathlib import Path

from playwright.sync_api import sync_playwright

BASE_DIR = Path("C:/CloudSentry Project")
DOCS_DIR = BASE_DIR / "docs" / "screenshots"
DOCS_DIR.mkdir(parents=True, exist_ok=True)

PORT = 8596
URL = f"http://localhost:{PORT}"


def main():
    print("=" * 70)
    print("CloudSentry — Capturing Targeted Branding Proof Screenshots")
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
            ctx = browser.new_context(viewport={"width": 1400, "height": 900})
            page = ctx.new_page()

            print(f"[*] Navigating to {URL}...")
            page.goto(URL, wait_until="networkidle", timeout=30000)
            time.sleep(3)

            # 1. Full Desktop Overview showing sidebar logo and main header
            shot_full = DOCS_DIR / "branding_overview_with_sidebar.png"
            page.screenshot(path=str(shot_full))
            print(f"  [+] Saved {shot_full}")

            # 2. Sidebar Closeup
            sidebar = page.locator('section[data-testid="stSidebar"]')
            if sidebar.count() > 0:
                shot_sidebar = DOCS_DIR / "branding_sidebar_closeup.png"
                sidebar.screenshot(path=str(shot_sidebar))
                print(f"  [+] Saved {shot_sidebar}")

            # 3. Main Brand Header Closeup
            try:
                shot_header = DOCS_DIR / "branding_main_header_closeup.png"
                page.screenshot(path=str(shot_header), clip={"x": 330, "y": 60, "width": 1020, "height": 65})
                print(f"  [+] Saved {shot_header}")
            except Exception as e:
                print(f"  [-] Could not clip header: {e}")

            # 4. Check page title and favicon link
            page_title = page.title()
            print(f"  [*] Page Title: {page_title}")
            favicons = page.locator('link[rel*="icon"]')
            if favicons.count() > 0:
                print(f"  [*] Favicon Link Tag Found: {favicons.first.get_attribute('href')[:60]}...")
            else:
                print("  [*] No favicon link tag found")

            ctx.close()
            browser.close()

    finally:
        print("[*] Terminating temporary Streamlit server...")
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except Exception:
            proc.kill()
        print("[+] Finished branding capture successfully.")


if __name__ == "__main__":
    main()
