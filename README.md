# ForenSight

**Evidence-grade incident triage in minutes.**

ForenSight is a privacy-first, 100% local log forensics and incident reporting web application built for Indian SMEs, IT service providers (MSPs), and independent security consultants who need structured triage, tamper-evident chain of custody, MITRE ATT&CK timelines, and Indian regulatory checklists without shipping sensitive logs to external clouds or LLM APIs.

> **Mandatory Notice:** ForenSight is an incident triage and reporting aid. It is **NOT** a replacement for a certified digital forensic examiner or qualified legal counsel. Every generated report carries this disclaimer.

---

## Why ForenSight?

- **SME Reality:** When a small business experiences an SSH compromise, web SQLi probe, Windows audit log clearing, or Business Email Compromise (BEC), logs are scattered and no dedicated DFIR analyst is on staff.
- **Indian Compliance Pressure:** CERT-In Directions (April 2022) mandate reporting specified cyber incidents within **6 hours** and preserving logs for **180 days**, while the **DPDP Act 2023** requires breach intimation and the **Bharatiya Sakshya Adhiniyam (BSA) 2023 Section 63** (replacing Section 65B of the Indian Evidence Act) governs electronic record admissibility.
- **Forensic Integrity First:** Every uploaded log is SHA-256 hashed in memory, encrypted at rest with a per-case **AES-256-GCM** Data Encryption Key (never written as plaintext to disk), and tracked in an append-only **SHA-256 hash-chained custody log** where any row or byte alteration is immediately detected.

---

## Key Features

- **Multi-Tenant Auth & RBAC:** Organization registration, Argon2id password hashing, `HttpOnly` + `SameSite=Lax` server-backed sessions, CSRF protection, rate limiting, account lockout, and strict `org_id` isolation across `admin`, `analyst`, and `viewer` roles.
- **Evidence Intake & Tamper-Evident Custody:** Allowlist (`.log`, `.txt`, `.csv`, `.json`, `.eml`), MIME/magic-byte sniffing, path-traversal sanitization, SHA-256 hashing, per-case wrapped DEK AES-256-GCM encryption at rest, "Verify Integrity & Chain" (`Verified` / `Broken at Entry #N`).
- **5 Normalized Log Parsers:** Linux `auth.log`/`syslog`, Apache/Nginx access logs, Windows Event Log CSV (`4624`, `4625`, `4672`, `4688`, `4720`, `1102`), Generic CSV/JSON/NDJSON, and `.eml` header/URL/attachment SHA-256 extractor — resilient to malformed lines.
- **10 Rule-Based MITRE ATT&CK Detectors + ML Anomaly Signal:**
  - Brute force & password spraying (`T1110`), Success after repeated failures (`T1078`), Login from unfamiliar IP range (`T1078`), Off-hours login (`T1078`), Privilege escalation (`T1548`), SQLi & XSS probes (`T1190`), Web directory enumeration (`T1595`), Audit log clearing (`T1070`), Suspicious account creation (`T1136`), Phishing header/attachment anomalies (`T1566`).
  - `scikit-learn` `IsolationForest` over 10-minute per-source behavioral windows (`request_rate`, `failure_ratio`, `unique_paths`, `hour_of_day`), displaying top contributing features in plain English and explicitly labeled **"Statistical Anomaly Signal — Not Proof of Compromise"**.
- **Unified Timeline & 1-Click Demo:** Collapses noisy repeats into readable clusters, presents a kill-chain summary, top IPs/accounts, findings drill-down, and processes **53,809 events in 0.994 seconds** (`< 3s` target).
- **Privacy Controls:** 100% local execution, zero external APIs/CDNs/telemetry, PII masking (`185.220.x.x`, `f***@domain`) ON by default for exports, per-org retention policy & secure deletion logged in custody chain.
- **Executive & Forensic PDF Reports (ReportLab):** Cover (white-label for MSP tier, watermark for Free tier), executive summary, SHA-256 evidence inventory, custody verification result, timeline, ATT&CK findings, CERT-In 6-hour & DPDP checklist, Indian legal provision mapper (`legal_refs.json`), and a **DRAFT BSA 2023 Section 63 Electronic Evidence Certificate** marked for lawyer review.

---

## Architecture

```mermaid
flowchart LR
    U["Browser (Jinja2 + Local HTMX)"] -->|HttpOnly Session + CSRF| API["FastAPI Routes & RBAC"]
    API --> ING["Evidence Intake (MIME Sniff + SHA-256)"]
    ING -->|AES-256-GCM Per-Case DEK| VAULT[("Encrypted Evidence Store")]
    API --> PARSE["Parsers (Linux, Web, WinCSV, JSON, EML)"]
    PARSE --> DB[("SQLite / PostgreSQL")]
    PARSE --> DET["10 Rule Detectors + IsolationForest ML"]
    DET --> TL["Collapsed Timeline & Analytics"]
    API <-->|Append & Verify SHA-256 Chain| CUST[("Custody Ledger")]
    TL --> PDF["ReportLab PDF + BSA s.63 Draft + Legal Refs"]
    CUST --> PDF
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for module responsibilities and data flow.

---

## Quick Start (2 Commands)

Prerequisites: Docker and Docker Compose.

```bash
cp .env.example .env
docker compose up --build
```

Open `http://localhost:8000` in your browser.

---

## Run locally

ForenSight defaults to **port 8000** (`http://localhost:8000`).

### Option A: Docker Compose
```bash
cp .env.example .env
docker compose up --build
```

### Option B: Local Python (Without Docker)
```bash
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
cp .env.example .env
alembic upgrade head
uvicorn app.main:app --reload
```

### LOCAL TEST LINKS
- **Landing Page:** `http://localhost:8000/`
- **Health Check (`{"status":"ok"}`):** `http://localhost:8000/health`
- **Register Organization:** `http://localhost:8000/register`
- **Login:** `http://localhost:8000/login`
- **Dashboard:** `http://localhost:8000/dashboard` (after registering/logging in)
- **Organization Admin & Custody Ledger:** `http://localhost:8000/admin` (after registering/logging in)
- **Demo Case Page:** `http://localhost:8000/cases/<id>` (redirects here automatically after clicking **Load Demo Case (1-Click)** on `/dashboard`)

### Troubleshooting
- **Port 8000 already in use:**
  - Find what is listening (`lsof -i :8000` on Linux/macOS or `netstat -ano | findstr :8000` on Windows) and stop it, OR change the port mapping in `docker-compose.yml` (e.g. `"8080:8000"`) or run `uvicorn app.main:app --reload --port 8080`.
- **Check container logs:**
  ```bash
  docker compose logs -f forensight
  ```
- **Clean reset (local dev):** Delete `./data/forensight.db` and `./data/evidence_store/` (or run `docker compose down -v` for Docker volumes) before restarting.

---

## 30-Second Demo Walkthrough

1. Open `http://localhost:8000/register` and create an organization workspace.
2. On the Dashboard, click **Load Demo Case (1-Click)**.
3. Observe the SHA-256 evidence hashes, the **Custody Chain: Verified** badge, the Kill-Chain summary, collapsed MITRE ATT&CK timeline, rule findings, and `IsolationForest` ML anomaly explanation.
4. Click **Inspect** on any finding to drill down to the normalized events.
5. Click **Download PDF Report (Masked)** to inspect the executive report, masked IPs/emails, CERT-In 6-hour & DPDP checklist, and the draft Section 63 BSA 2023 certificate.
6. **Tamper Detection Demo:** Alter one row in `custody_logs` or flip a byte in `data/evidence_store/<case_id>/<evidence_id>.enc`, then click **Verify Integrity & Chain** — the UI immediately switches to **Custody Broken at Entry #N** or **Evidence Tamper Detected!**.

---

## How the custody chain works

Think of ForenSight's custody chain like a numbered, sealed ledger where every new line includes a fingerprint of the line before it:

1. **Every action gets a row:** Whenever someone registers, logs in, creates a case, uploads evidence, views a case, runs analysis, verifies integrity, exports a PDF, or deletes/purges a case, ForenSight appends a numbered entry (`#1, #2, #3, ...`) scoped to that organization.
2. **Each row locks in the previous row:** Before saving entry `#N`, ForenSight takes the SHA-256 fingerprint (`entry_hash`) of entry `#N-1` (starting from 64 zeros for entry `#1`), combines it with the current entry's exact UTC timestamp, actor, action, case ID, evidence ID, and details, and computes a new SHA-256 hash.
3. **Any alteration breaks the chain:** If anyone opens the database and edits a single character (for example, changing an actor email or action on entry `#2`), or deletes a row, `verify_custody_chain()` recomputes every hash from `#1` onward and immediately detects the mismatch — flagging **`Custody Broken at Entry #2`** in red across the UI and PDF reports.
4. **Deletes stay accountable:** Even when you click **Delete Case Now** or run a retention purge (which wipes the encrypted evidence files from disk), the `delete` or `retention_purge` custody entry remains in the ledger so the audit trail stays intact and verified.

---

## Privacy & Security Summary

- **100% Local Execution:** Zero external LLM calls, zero third-party browser CDNs, and zero telemetry (`htmx.min.js` and CSS are served from `app/static/`).
- **Encrypted Evidence at Rest:** Uploads are validated via extension allowlist, magic-byte/null-byte sniffing, and path sanitization, then encrypted with per-case AES-256-GCM keys wrapped by `FORENSIGHT_MASTER_KEY`. Plaintext evidence never touches disk.
- **PII Masking & Retention:** IPv4/IPv6 addresses (`185.220.x.x`) and emails (`f***@domain`) are masked by default in exports; retention purges overwrite and unlink encrypted blobs while preserving custody entries.
- **Hardened Web Controls:** Argon2id password hashing, `HttpOnly` + `SameSite=Lax` sessions, synchronizer CSRF tokens, `slowapi` rate limiting, account lockout (`423`), strict `Content-Security-Policy`, and `org_id` multi-tenant isolation. See [docs/SECURITY.md](docs/SECURITY.md) and [docs/PRIVACY.md](docs/PRIVACY.md).

---

## Design Decisions

1. **Per-Organization Hash-Chained Custody Ledger with Canonical UTC Strings:** Org-wide events (`register`, `login`, `role_change`, `delete`, `retention_purge`) share the same tamper-evident chain as case events (`case_create`, `upload`, `view`, `analyze`, `verify`, `export`). Timestamps are stored as canonical ISO-8601 strings (`timestamp_iso`) alongside `DateTime` columns so SQLite and PostgreSQL compute identical SHA-256 digests without timezone/microsecond drift.
2. **Envelope Encryption with Per-Case DEKs:** Each case generates a random 256-bit Data Encryption Key wrapped by `FORENSIGHT_MASTER_KEY`. Plaintext evidence is processed strictly in memory and never written to disk.
3. **Zero Third-Party Browser Scripts:** `htmx.min.js` and CSS are served locally from `app/static/` with a strict `Content-Security-Policy` (`script-src 'self'`), guaranteeing zero data leakage via third-party CDNs.
4. **Placeholder Dev Key Guard:** `.env.example` ships with an explicit 32-zero-byte placeholder (`FORENSIGHT_MASTER_KEY=AAA...=`) so `cp .env.example .env && docker compose up` works out of the box, while `FORENSIGHT_ENV=production` refuses startup unless real cryptographic keys are supplied.

---

## Verification & Evaluation

Run the full verification suite:

```bash
pytest -v
ruff check app tests scripts
bandit -r app -c pyproject.toml
python scripts/evaluate.py
```

Measured on seeded synthetic corpus (`seed=42`, see [docs/EVALUATION.md](docs/EVALUATION.md)):
- **MITRE ATT&CK Technique Coverage:** Precision `1.000`, Recall `1.000`, F1 `1.000` (8/8 expected techniques)
- **50k-Event Benchmark:** **53,809 events** parsed and analyzed in **0.994 s** (`< 3.000 s` target)

---

## Limitations & Roadmap

### Honest Limitations
- Incident triage aid only — does not perform memory forensics, disk imaging, or malware reverse engineering.
- Synthetic evaluation benchmarks rule correctness on known scenarios; production environments require IP/scanner allowlisting to minimize false positives on `off_hours_login` and `login_new_ip`.
- `IsolationForest` highlights statistical outliers and is never proof of compromise.

### Roadmap
1. Background task worker (Celery/ARQ) + streaming chunked parser for multi-gigabyte archives.
2. Live syslog/webhook ingestion collector with mTLS client authentication.
3. Custom per-organization Sigma/YAML rule editor and allowlist tuning.
4. Multi-case IOC correlation across MSP client workspaces.
5. Hardware Security Module (HSM) / Cloud KMS integration for `FORENSIGHT_MASTER_KEY`.

---

## Documentation Index

- [Architecture](docs/ARCHITECTURE.md)
- [Security & Threat Model](docs/SECURITY.md)
- [Privacy & DPDP Alignment](docs/PRIVACY.md)
- [Detector Evaluation & Benchmark](docs/EVALUATION.md)
- [Interview & Technical Deep-Dive Notes](docs/INTERVIEW_NOTES.md)
- [VPS Deployment Guide (India / Caddy HTTPS)](docs/DEPLOYMENT.md)
- [Pricing & Quotas](docs/PRICING.md)
- [Privacy Policy Template (Lawyer Review)](docs/PRIVACY_POLICY_TEMPLATE.md)
- [Terms of Service Template (Lawyer Review)](docs/TERMS_OF_SERVICE_TEMPLATE.md)
- [Screenshots Guide](docs/screenshots/README.md)
- [Contributing](CONTRIBUTING.md) & [MIT License](LICENSE)
