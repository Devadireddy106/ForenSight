"""Optional Playwright script to capture UI screenshots for README and portfolio."""

from __future__ import annotations

import os
import sys
from pathlib import Path

OUT_DIR = Path(__file__).resolve().parent.parent / "docs" / "screenshots"


def main() -> None:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("Playwright is not installed. Install with: pip install playwright && playwright install chromium")
        sys.exit(1)

    base_url = os.environ.get("FORENSIGHT_BASE_URL", "http://localhost:8000")
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    with sync_playwright() as p:
        browser = p.chromium.launch()
        page = browser.new_page(viewport={"width": 1366, "height": 900})

        page.goto(f"{base_url}/", wait_until="networkidle")
        page.screenshot(path=str(OUT_DIR / "01_landing.png"), full_page=True)

        page.goto(f"{base_url}/register", wait_until="networkidle")
        page.fill('input[name="org_name"]', "Acme India Demo")
        page.fill('input[name="full_name"]', "Demo Analyst")
        page.fill('input[name="email"]', "demo-shot@acme.in")
        page.fill('input[name="password"]', "DemoPass!123")
        page.click('button[type="submit"]')
        page.wait_for_url("**/dashboard")
        page.screenshot(path=str(OUT_DIR / "02_dashboard.png"), full_page=True)

        page.click('button:has-text("Load Demo Case")')
        page.wait_for_url("**/cases/**")
        page.screenshot(path=str(OUT_DIR / "03_case_timeline.png"), full_page=True)

        browser.close()
        print(f"Screenshots saved to {OUT_DIR}")


if __name__ == "__main__":
    main()
