# ForenSight Architecture

## Directory Structure

```text
forensight/
├── app/
│   ├── api/          # FastAPI routers (auth, cases, admin, pages, dependencies)
│   ├── core/         # Config, DB engine, Argon2/CSRF/headers, AES-GCM crypto, plans, logging
│   ├── models/       # SQLAlchemy 2.0 ORM models (Organization, User, Case, Evidence, Event, Finding, CustodyLog)
│   ├── services/     # Ingest, parsers, rule+ML detection, timeline, reporting, legal mapper, retention, demo
│   ├── static/       # Local CSS & vendored HTMX JS (zero external CDN requests)
│   └── templates/    # Jinja2 HTML views
├── alembic/          # Database schema migrations (SQLite dev / PostgreSQL prod)
├── docs/             # Architecture, security, privacy, deployment, legal templates, evaluation
├── scripts/          # Synthetic log generator, evaluation harness, screenshot helper
└── tests/            # Pytest suite (crypto, custody, RBAC, tenancy, parsers, detectors, PDF, retention)
```

## Data Flow

1. **Authentication & Tenancy:** Every user belongs to exactly one `Organization`. Sessions use random 256-bit tokens (stored as SHA-256 hashes in `user_sessions`), `HttpOnly` + `SameSite=Lax` cookies, and synchronizer CSRF tokens. All case, evidence, event, and custody queries filter by `org_id`.
2. **Evidence Intake (`app/services/ingest.py`):** Uploads are read incrementally within plan size limits, sanitized against path traversal, validated via extension allowlist and magic-byte/MIME sniffing, hashed with SHA-256, and encrypted with a per-case 256-bit DEK wrapped by `FORENSIGHT_MASTER_KEY`.
3. **Normalization & Detection (`parsers.py`, `detection.py`):** Evidence is decrypted in memory only, normalized to the unified `Event` schema, bulk-inserted into SQL, and evaluated by 10 rule-based MITRE ATT&CK detectors plus `IsolationForest` over 10-minute behavioral buckets.
4. **Custody Ledger (`custody.py`):** Every security-relevant action computes `SHA256(prev_hash + canonical_json_payload)` and appends a sequential entry (`seq = 1..N`) per organization.
5. **Reporting (`reporting.py`):** Renders an executive PDF with ReportLab including PII masking, watermark/white-label controls, CERT-In/DPDP checklist, Indian legal references (`legal_refs.json`), and a draft Section 63 BSA 2023 certificate.
