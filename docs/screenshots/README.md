# Screenshots Guide

Store UI screenshots for your README and portfolio demo in this directory (`docs/screenshots/`).

## Automated Capture (Optional)

1. Start the app locally:
   ```bash
   cp .env.example .env
   docker compose up --build
   ```
2. Install Playwright in your virtual environment and run `scripts/take_screenshots.py`:
   ```bash
   pip install playwright
   playwright install chromium
   python scripts/take_screenshots.py
   ```

## Captured Screenshots

1. `01_landing.png` — Public landing page & privacy promise
2. `02_dashboard.png` — Dashboard with `Custody Chain: Verified` badge & 1-click Demo button
3. `03_case_timeline.png` — Case view showing kill-chain summary, encrypted evidence vault, and MITRE ATT&CK findings
4. `03b_timeline_section.png` — Unified Chronological Attack Timeline (collapsed clusters) and Indian Legal Reference Mapper
5. `04_tamper_detected.png` — Case view showing `Custody Broken at Entry #2` after tampering a DB row
6. `05_pdf_report.png` — Exported masked PDF first page showing Free-tier watermark, PII masking, custody status, and mandatory disclaimer

## Manual Capture Instructions (If Regenerating)

1. Start the app locally (`docker compose up --build` or `uvicorn app.main:app --reload`).
2. Open `http://localhost:8000/register`, create an organization workspace, and capture `01_landing.png` and `02_dashboard.png`.
3. Click **Load Demo Case (1-Click)** and capture `03_case_timeline.png` and `03b_timeline_section.png`.
4. To capture `04_tamper_detected.png`, alter `custody_logs.action` on `seq = 2` in `data/forensight.db`, reload `/cases/<id>`, capture, then restore the original value.
5. Click **Download PDF Report (Masked)** and screenshot page 1 (`05_pdf_report.png`).
