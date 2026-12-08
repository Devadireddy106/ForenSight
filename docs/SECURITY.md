# ForenSight Security Architecture & Threat Model

This document summarizes ForenSight's threat model, implemented security controls, endpoint access matrix, runtime verification results, and honest security limitations.

---

## 1. Threat Model

| Asset / Surface | Threat | Mitigation Implemented |
|---|---|---|
| **Stored Evidence Blobs** | Disk theft or unauthorized read of sensitive log/email evidence | AES-256-GCM envelope encryption (`app/core/crypto.py`) with a unique random 256-bit per-case Data Encryption Key (DEK) wrapped by `FORENSIGHT_MASTER_KEY` and AAD-bound (`org_id:case_id:evidence_id`). Plaintext evidence is processed strictly in memory and never written to disk. |
| **Chain of Custody Ledger** | Insider or attacker alters, backdates, or deletes audit entries | Per-organization append-only SHA-256 hash chain (`entry_hash = SHA256(prev_hash + canonical_payload)` with canonical `timestamp_iso` strings in `app/services/custody.py`). Any modified or deleted row fails verification at the exact sequence number (`Custody Broken at Entry #N`). |
| **Multi-Tenant Isolation** | Horizontal privilege escalation (IDOR across organizations) | Every DB query and `get_org_case_or_404` enforces `org_id == ctx.org.id`. Cross-organization access returns `404 Not Found` without leaking resource existence. |
| **Role Escalation** | Read-only `viewer` or `analyst` performing privileged actions | RBAC dependency `require_roles(...)` enforces `admin`/`analyst` on case/evidence mutations and `admin` only on user invites, role updates, retention policy/purge, and plan updates. |
| **Authentication & Brute Force** | Credential stuffing, weak hashes, password guessing | Argon2id password hashing (`time_cost=2, memory_cost=65536, parallelism=2`), `slowapi` rate limiting (`AUTH_RATE_LIMIT=10/minute`), and DB-persisted account lockout (`423 Locked` for 15 minutes after 5 failed attempts). |
| **Session Hijacking & CSRF** | Cookie theft via XSS or cross-site forged state mutations | Random 256-bit session tokens stored only as SHA-256 hashes (`user_sessions.token_hash`), `HttpOnly` + `SameSite=Lax` cookies, server-side revocation on logout, and synchronizer CSRF tokens (`X-CSRF-Token` header or `csrf_token` form field) checked via `hmac.compare_digest`. |
| **Malicious File Uploads** | Path traversal, zip bombs, disguised binaries, memory DoS | Extension allowlist (`.log`, `.txt`, `.csv`, `.json`, `.eml`), binary/archive magic-byte and null-byte sniffing, `Path.name` + regex filename sanitization, `is_relative_to` storage boundary check, bounded streaming reads (`read_upload_bounded`), and `X-Content-Type-Options: nosniff`. Uploads are never executed or rendered as HTML. |
| **XSS & Clickjacking** | Script injection via log payloads or iframe embedding | Strict CSP (`default-src 'self'; script-src 'self'; frame-ancestors 'none'`), `X-Frame-Options: DENY`, local-only vendored `htmx.min.js` (zero external CDNs), and Jinja2 autoescaping (`escape` / `textContent` in DOM). |
| **Runtime Data Leakage** | Exfiltrating logs to external APIs or leaking PII in stdout logs | Zero external network calls at runtime; `PrivacySanitizingFilter` in `app/core/logging.py` redacts email addresses and IPv4 addresses from application logs; PII masking is enabled by default for exports. |
| **API Abuse / Flooding** | High-rate scraping or request bursts | `SlowAPIMiddleware` enforces global `API_RATE_LIMIT` (`120/minute` default) alongside tighter `AUTH_RATE_LIMIT` (`10/minute`) on auth endpoints. |

---

## 2. Endpoint Authentication, Role & CSRF Matrix

| Endpoint | Auth Required | Allowed Roles | CSRF Required | Tenant Scoped |
|---|---|---|---|---|
| `GET /`, `/login`, `/register`, `/health` | No | Public | N/A | N/A |
| `POST /api/auth/register`, `/api/auth/login` | No | Public (Rate-limited) | No (pre-session) | Creates / authenticates own org |
| `POST /api/auth/logout` | Yes | Any authenticated | Yes | Own session |
| `GET /api/auth/me` | Yes | Any authenticated | N/A | Own user/org |
| `GET /dashboard`, `/admin`, `/cases/{case_id}` | Yes (303 redirect) | `admin`, `analyst`, `viewer` | N/A | `org_id == ctx.org.id` |
| `GET /api/cases`, `/{case_id}`, `/{case_id}/findings/{fid}/events`, `/{case_id}/report.pdf` | Yes (401) | `admin`, `analyst`, `viewer` | N/A | `org_id == ctx.org.id` |
| `POST /api/cases/{case_id}/verify` | Yes (401) | `admin`, `analyst`, `viewer` | Yes | `org_id == ctx.org.id` |
| `POST /api/cases`, `/demo`, `/{case_id}/upload`, `/{case_id}/analyze`, `/{case_id}/toggle-mask`, `/{case_id}/delete` | Yes (401) | `admin`, `analyst` | Yes | `org_id == ctx.org.id` |
| `GET /api/admin/custody/verify` | Yes (401) | `admin`, `analyst`, `viewer` | N/A | `org_id == ctx.org.id` |
| `POST /api/admin/invite`, `/users/{id}/role`, `/retention`, `/retention/purge`, `/plan` | Yes (401) | `admin` only | Yes | `org_id == ctx.org.id` |

---

## 3. Key Management & Startup Guards

- **Master Key (`FORENSIGHT_MASTER_KEY`):** 32-byte AES-256 key supplied via environment variable (never committed to git). `FORENSIGHT_ENV=production` refuses startup if the demo all-zero placeholder key (`AAA...=`) or weak/placeholder `FORENSIGHT_SESSION_SECRET` is configured.
- **Per-Case DEKs:** Every case generates a unique 32-byte random DEK (`os.urandom(32)`), wrapped via AES-256-GCM (`aad=b"forensight-dek-wrap-v1"`) and stored in `cases.wrapped_dek`.
- **Rotation Guidance:** Rotate `FORENSIGHT_MASTER_KEY` by unwrapping existing `cases.wrapped_dek` values with the old key and re-wrapping with the new key without re-encrypting evidence blobs.

---

## 4. Known Security Limitations

1. **Application-Managed Master Key:** In this standalone deployment, `FORENSIGHT_MASTER_KEY` resides in process memory via `.env`/environment variables rather than a hardware HSM or Cloud KMS. Compromise of the host root user or runtime environment exposes keys in memory.
2. **Database-Co-Located Custody Ledger:** Because `custody_logs` lives in the same SQLite/PostgreSQL database as application tables, a DB superuser who modifies rows *and* recomputes every subsequent `entry_hash` from the tampered point onward could forge a valid chain unless head hashes are periodically anchored externally (e.g., WORM storage or syslog).
3. **In-Memory Rate Limiter & Unbounded Raw Bytes in Parsed Events:** `slowapi` uses in-memory storage by default (per-process rather than Redis-shared across multiple workers), and normalized `events` rows stored in the database (`user`, `src_ip`, `raw_ref`) are not separately encrypted at the column level (relying on full-disk/DB volume encryption in production).
4. **Best-Effort Secure File Wipe:** `secure_delete_file()` overwrites encrypted `.enc` files with zero bytes and calls `os.fsync()` before unlinking, which is effective on traditional block storage but cannot guarantee physical block erasure on copy-on-write filesystems (APFS/ZFS/Btrfs) or SSD wear-leveling layers — hence per-case AES-256-GCM encryption remains the primary confidentiality control.
5. **TLS Termination Responsibility:** Local development runs over plain HTTP (`COOKIE_SECURE=false`). Production deployments **must** sit behind a TLS-terminating reverse proxy (e.g., Caddy/Nginx, see [DEPLOYMENT.md](DEPLOYMENT.md)) with `COOKIE_SECURE=true` and `FORENSIGHT_ENV=production`.
6. **User Enumeration Timing on Login:** Checking account existence/lockout before running Argon2id introduces a measurable timing difference between unknown emails and valid accounts during login.
