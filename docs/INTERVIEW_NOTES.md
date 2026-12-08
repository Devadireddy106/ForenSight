# ForenSight Technical & Interview Notes

Plain-language explanations of ForenSight's cryptographic, forensic, detection, privacy, and Indian regulatory design choices.

---

## 1. SHA-256 Hashing & Re-Verification

- **What happens at upload:** Before any log or `.eml` file is saved, ForenSight reads it into memory (bounded by plan upload limits) and computes its **SHA-256** cryptographic digest (`compute_sha256` in `app/core/crypto.py`). A 1-bit change anywhere in the file produces a completely different 64-character hex digest.
- **How re-verification works:** When an analyst clicks **Verify Integrity & Chain** (`POST /api/cases/{case_id}/verify`), ForenSight reads the encrypted `.enc` blob from disk, decrypts it strictly in memory using the case's Data Encryption Key, recomputes SHA-256 over the decrypted bytes, and compares it against `evidence_files.sha256_hex` stored at intake.
- **Two layers of tamper detection:** AES-256-GCM authentication fails immediately if even a single ciphertext byte or AAD metadata (`org_id:case_id:evidence_id`) is altered on disk, and the recomputed SHA-256 independently confirms exact bit-for-bit fidelity of the original evidence.

---

## 2. Hash-Chained Custody Log & Tamper Detection

- **How the chain works:** Every security-relevant event (`register`, `login`, `case_create`, `upload`, `view`, `analyze`, `verify`, `export`, `delete`, `retention_purge`, `role_change`) appends a sequential row (`seq = 1, 2, 3, ...`) to `custody_logs` for that organization.
- **Linking formula:**
  $$\text{entry\_hash}_n = \text{SHA256}(\text{prev\_hash}_n \parallel \text{canonical\_json}_n)$$
  Entry `#1` starts with `prev_hash = "0" * 64` (`GENESIS_HASH`). Every subsequent entry hashes the previous entry's `entry_hash` together with a deterministic JSON string containing `org_id`, `seq`, `timestamp_iso`, `actor_id`, `actor_email`, `action`, `case_id`, `evidence_id`, and `details_json`.
- **Why `timestamp_iso` matters:** SQLite drops timezone offsets on `DateTime` columns while PostgreSQL preserves them. Storing canonical UTC ISO-8601 strings (`timestamp_iso`) guarantees identical SHA-256 verification across SQLite and PostgreSQL.
- **Tamper detection:** `verify_custody_chain()` walks entries `1..N` in order. If someone edits a column (`actor_email`, `action`, `details_json`, etc.) or deletes a row in the database, either the sequence numbers have a gap, `prev_hash` mismatches, or the recomputed digest mismatches `entry_hash`, immediately surfacing **`Custody Broken at Entry #N`**.

---

## 3. Rule-Based Detectors & Likely False Positives

ForenSight runs 10 rule-based detector modules (producing 11 distinct `detector_id`s) mapped to MITRE ATT&CK (`app/services/detection.py`):

| Detector | ATT&CK | Detection Logic | Likely False Positive in Production |
|---|---|---|---|
| **Brute Force / Password Spraying** (`brute_force`) | `T1110` | `>= 5` auth failures from one IP within 15 minutes, or `>= 3` distinct targeted usernames. | Shared NAT gateway / office IP where multiple employees mistype passwords, or misconfigured CI/monitoring scripts using stale SSH keys. |
| **Success After Repeated Failures** (`success_after_failures`) | `T1078` | A successful login for a user after `>= 3` prior failures within 60 minutes. | User forgot their updated password, failed 3 times, then succeeded on the 4th attempt (or via SSO/SSH fallback). |
| **Login from Unfamiliar IP Range** (`login_new_ip`) | `T1078` | User authenticates successfully from a `/16` IPv4 (or `/32` IPv6) prefix different from their baseline most-frequent prefix. | Employee connecting from home ISP, mobile hotspot, or corporate VPN exit node rotation while traveling. |
| **Off-Hours Login** (`off_hours_login`) | `T1078` | Successful login outside configured business hours (`08:00–20:00 Asia/Kolkata` by default). | On-call engineers deploying patches, automated maintenance jobs, or overseas remote staff in another time zone. |
| **Privilege Escalation** (`privilege_escalation`) | `T1548` | `sudo`/`su` to `root` or suspicious commands (`/bin/bash`, `powershell -enc`, etc.), Windows Event `4672` for non-system users, or `4688` suspicious process creation. | Routine `sudo` administration by DevOps engineers or legitimate PowerShell admin automation scripts. |
| **Web SQLi & XSS Probes** (`web_sqli`, `web_xss`) | `T1190` | Regex matching URL-decoded HTTP paths against SQLi (`UNION SELECT`, `OR '1'='1'`, `SLEEP(...)`) and XSS (`<script>`, `onerror=`, `document.cookie`) patterns. | Security/QA testing or URL query parameters containing literal words like `select ... from` in a search/analytics endpoint. |
| **Web Directory Enumeration / Scanner** (`web_scanner`) | `T1595` | `>= 8` distinct `401/403/404` paths from one IP, or known scanner User-Agents (`nikto`, `sqlmap`, `gobuster`, `nmap`, `nuclei`). | Authorized internal vulnerability scans (Nessus/Nuclei) or a broken frontend build requesting missing assets. |
| **Audit Log Clearing** (`log_clearing`) | `T1070` | Windows Event ID `1102`, or Linux/Windows commands like `wevtutil cl`, `rm -rf /var/log`, `history -c`. | Scheduled log rotation or administrative cleanup scripts that invoke truncation/cleanup directly instead of `logrotate`. |
| **Suspicious Account Creation** (`suspicious_account_creation`) | `T1136` | Linux `useradd`/`adduser` or Windows Event ID `4720` account creation events. | Legitimate employee onboarding or automated service-account provisioning via IT ticketing/Ansible. |
| **Phishing Email Anomalies** (`phishing_headers`) | `T1566` | `.eml` checks for SPF/DKIM/DMARC failures, `Reply-To`/`Return-Path` domain mismatch vs `From`, IP-literal URLs, urgent financial lure phrases, and risky attachments (`.xlsm`, `.exe`, `.ps1`, etc.). | Misconfigured third-party marketing/invoicing vendors sending legitimate invoices with broken SPF/DKIM or generic urgent subject lines ("Invoice Overdue"). |

---

## 4. Why `IsolationForest` (and Why It Is Only a Signal)

- **Why Isolation Forest:** Security logs in SMB environments rarely come with labeled attack datasets. `IsolationForest` is an **unsupervised** tree-based anomaly detector that isolates rare points quickly (short average path length in random partitions) without requiring labeled training data and runs in milliseconds on CPU (`53,809` events parsed + analyzed in under 1 second).
- **Feature engineering:** ForenSight aggregates events into 10-minute per-source-entity windows with 4 behavioral features: `request_rate`, `failure_ratio`, `unique_paths`, and `hour_of_day` (local business timezone).
- **Plain-English explainability:** Rather than returning an opaque score, ForenSight computes robust IQR-normalized deviations against the case median to highlight the top contributing features (e.g., `failure_ratio=1.00 (baseline median 0.00)`).
- **Critical caveat:** Statistical anomaly $\neq$ compromise. Legitimate night backups, vulnerability scans, or deployment bursts will look anomalous; therefore every ML finding has severity `info` and is explicitly labeled **"ANOMALY SIGNAL (NOT PROOF OF COMPROMISE)"**.

---

## 5. AES-256-GCM Envelope Encryption with Per-Case Keys

- **Two-tier key hierarchy:**
  1. **Master Key (`FORENSIGHT_MASTER_KEY`):** 256-bit key supplied via environment variable. Never stored in the database.
  2. **Per-Case Data Encryption Key (DEK):** Each case generates its own `os.urandom(32)` key, encrypted (wrapped) with the master key using `AESGCM` + AAD `forensight-dek-wrap-v1`, and stored in `cases.wrapped_dek`.
- **Why AES-256-GCM:** Provides both confidentiality and authenticated integrity (128-bit GCM auth tag). Each evidence blob uses a fresh 96-bit random nonce (`os.urandom(12)`) and binds `org_id:case_id:evidence_id` as Additional Authenticated Data (AAD), preventing ciphertext swapping across cases or tenants.
- **Why envelope encryption:** Key rotation only requires re-wrapping small `wrapped_dek` strings rather than re-encrypting gigabytes of evidence blobs, and deleting/destroying a case's DEK cryptographically renders its blobs unrecoverable.

---

## 6. DPDP Act 2023-Aligned Design

Under India's **Digital Personal Data Protection (DPDP) Act, 2023**:
- **Data Sovereignty & Minimization:** All parsing, ML scoring, and PDF generation run 100% locally — zero log lines or PII ever leave the customer's server to external clouds or LLM APIs.
- **Default PII Redaction:** Case views and PDF exports enable PII masking by default (`185.220.101.4` $\rightarrow$ `185.220.x.x`, `finance@acme-india.example` $\rightarrow$ `f***@acme-india.example`), and application stdout logs strip emails and IPv4 addresses via `PrivacySanitizingFilter`.
- **Purpose Limitation & Storage Limitation:** Organizations configure explicit retention windows (`retention_days`), with one-click **Delete Case Now** and automated retention purges that securely wipe encrypted blobs while preserving an anonymized/metadata-level custody audit entry.
- **Breach Intimation Readiness (Section 8(6)):** Every PDF report includes a DPDP Section 8(6) & CERT-In 6-hour notification checklist so Data Fiduciaries can rapidly assess whether personal data was impacted.

---

## 7. Section 63, Bharatiya Sakshya Adhiniyam (BSA), 2023

- **Background:** Effective July 1, 2024, **Section 63 of the BSA 2023** replaced **Section 65B of the Indian Evidence Act, 1872** as the statutory requirement for admissibility of electronic records in Indian legal proceedings.
- **Key requirement:** Secondary electronic records (such as exported log triage reports or copies of server logs) must be accompanied by a **two-part certificate** per the BSA Schedule:
  - **Part A (Custodian Declaration):** Signed by the person in lawful control of the computer system/server confirming regular operation and accurate reproduction.
  - **Part B (Technical Expert Certification):** Signed by an expert certifying the cryptographic hash value(s) and integrity verification method.
- **How ForenSight helps:** Appendix A of every generated PDF pre-populates the system environment details, SHA-256 evidence file digests, custody ledger head hash, and Part A / Part B templates — explicitly stamped **"DRAFT FOR LAWYER REVIEW"** so legal counsel and a certified examiner can review, verify, and execute it properly.
