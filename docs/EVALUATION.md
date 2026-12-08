# ForenSight Detector Evaluation

Generated automatically by `scripts/evaluate.py` on `2026-12-03 05:57:40 UTC` using seeded synthetic evidence (`seed=42`).
All metrics below are computed directly from actual parser and detector executions — no values are estimated or hard-coded.

## 1. Synthetic Corpus Summary

| Evidence File | Detected Format | Parsed Events | Skipped Lines |
|---|---|---:|---:|
| `linux_auth.log` | `linux_auth` | 72 | 0 |
| `nginx_access.log` | `web_access` | 75 | 0 |
| `windows_security_events.csv` | `windows_evtx_csv` | 29 | 0 |
| `phishing_invoice_lure.eml` | `email_eml` | 1 | 0 |

- **Total Events Analyzed:** 177
- **End-to-End Parse + Detection Time:** 239.42 ms
- **Rule-Based Findings Produced:** 18
- **ML Anomaly Signals (`IsolationForest`) Produced:** 5

## 2. Ground-Truth Precision & Recall

### MITRE ATT&CK Technique Coverage
- **Expected Techniques (8):** `T1070, T1078, T1110, T1136, T1190, T1548, T1566, T1595`
- **Detected Techniques (8):** `T1070, T1078, T1110, T1136, T1190, T1548, T1566, T1595`
- **True Positives:** `T1070, T1078, T1110, T1136, T1190, T1548, T1566, T1595`
- **False Positives:** `None`
- **False Negatives:** `None`
- **Precision:** `1.000`
- **Recall:** `1.000`
- **F1 Score:** `1.000`

### Detector-Level Coverage
- **Expected Detectors (11):** `brute_force, log_clearing, login_new_ip, off_hours_login, phishing_headers, privilege_escalation, success_after_failures, suspicious_account_creation, web_scanner, web_sqli, web_xss`
- **Triggered Detectors (11):** `brute_force, log_clearing, login_new_ip, off_hours_login, phishing_headers, privilege_escalation, success_after_failures, suspicious_account_creation, web_scanner, web_sqli, web_xss`
- **Precision:** `1.000`
- **Recall:** `1.000`
- **F1 Score:** `1.000`

## 3. Findings Detail (Seed 42 Run)

| Detector | Technique | Severity | Confidence | Linked Events | Title |
|---|---|---|---:|---:|---|
| `log_clearing` | `T1070` | critical | 0.95 | 1 | Audit Log Clearing / Defense Evasion (1 event(s)) |
| `web_sqli` | `T1190` | critical | 0.93 | 3 | SQL Injection (SQLi) Attack Patterns (3 requests) |
| `success_after_failures` | `T1078` | critical | 0.92 | 4 | Successful Login After Repeated Failures for 'opsadmin' |
| `success_after_failures` | `T1078` | critical | 0.92 | 7 | Successful Login After Repeated Failures for 'svc_admin' |
| `brute_force` | `T1110` | high | 0.96 | 18 | Password Spraying from 185.220.101.4 |
| `phishing_headers` | `T1566` | high | 0.95 | 1 | Phishing Email Header & Payload Anomalies (Urgent: Invoice Overdue - Verify Your Account & Wire Tr) |
| `web_xss` | `T1190` | high | 0.88 | 2 | Cross-Site Scripting (XSS) Probe Patterns (2 requests) |
| `privilege_escalation` | `T1548` | high | 0.86 | 13 | Privilege Escalation / Elevated Execution (13 event(s)) |
| `suspicious_account_creation` | `T1136` | high | 0.84 | 2 | New Local/Domain Account Created (audit_helper$, svc_backup) |
| `web_scanner` | `T1595` | medium | 0.89 | 10 | Automated Web Scanning / Directory Enumeration from 198.51.100.77 |
| `web_scanner` | `T1595` | medium | 0.89 | 3 | Automated Web Scanning / Directory Enumeration from 203.0.113.88 |
| `brute_force` | `T1110` | medium | 0.81 | 6 | Brute-Force Login Attempts from 91.214.124.55 |
| `login_new_ip` | `T1078` | medium | 0.76 | 1 | Login from Unfamiliar IP Range for 'opsadmin' |
| `login_new_ip` | `T1078` | medium | 0.76 | 1 | Login from Unfamiliar IP Range for 'rohit.sharma' |
| `login_new_ip` | `T1078` | medium | 0.76 | 6 | Login from Unfamiliar IP Range for 'priya.nair' |
| `off_hours_login` | `T1078` | medium | 0.70 | 1 | Off-Hours Successful Login by 'opsadmin' |
| `off_hours_login` | `T1078` | medium | 0.70 | 1 | Off-Hours Successful Login by 'rohit.sharma' |
| `off_hours_login` | `T1078` | medium | 0.70 | 1 | Off-Hours Successful Login by 'svc_admin' |
| `ml_isolation_forest` | `ML-ANOMALY` | info | 0.85 | 19 | ML Anomaly Signal: Unusual Activity Window for '185.220.101.4' |
| `ml_isolation_forest` | `ML-ANOMALY` | info | 0.85 | 10 | ML Anomaly Signal: Unusual Activity Window for '198.51.100.77' |
| `ml_isolation_forest` | `ML-ANOMALY` | info | 0.80 | 8 | ML Anomaly Signal: Unusual Activity Window for '91.214.124.55' |
| `ml_isolation_forest` | `ML-ANOMALY` | info | 0.79 | 3 | ML Anomaly Signal: Unusual Activity Window for '203.0.113.88' |
| `ml_isolation_forest` | `ML-ANOMALY` | info | 0.75 | 1 | ML Anomaly Signal: Unusual Activity Window for 'svc_admin' |

## 4. 50k-Event Performance Benchmark

- **Benchmark Volume:** 53,809 normalized events (`baseline_multiplier=420`)
- **Parsing Duration:** 0.767 s
- **Detection Duration (10 Rules + IsolationForest):** 1.191 s
- **Total Parse + Detect Time:** 1.957 s (target: `< 3.000 s`)
- **Findings Surfaced on 50k Corpus:** 23

## 5. Honest Limitations

1. **Synthetic Evaluation Bias:** High precision/recall on our seeded corpus confirms the rules trigger accurately on known scenarios; real-world enterprise logs contain custom formats, NAT gateways, VPN IP churn, and legitimate vulnerability scanners that will produce false positives (`off_hours_login`, `login_new_ip`, `web_scanner`) without per-org allowlists.
2. **Signature Evasion:** Rule-based SQLi/XSS regexes catch common encodings (including URL-encoded payloads) but can be bypassed by double-encoding, JSON-body attacks (which standard Nginx access logs do not record), or novel obfuscation.
3. **Unsupervised ML Caveat:** `IsolationForest` flags statistical outliers within 10-minute windows (`request_rate`, `failure_ratio`, `unique_paths`, `hour_of_day`). It is **not proof of compromise** and may flag legitimate cron jobs, backups, or deployment bursts.
4. **No Endpoint Memory / Disk Forensics:** ForenSight triages logs and `.eml` headers only; it does not acquire RAM dumps, inspect binary malware payloads, or replace a certified forensic examiner.
5. **Timestamp Assumptions:** Classic RFC-3164 syslog lines (`Nov 20 10:02:01`) lack an explicit year and default to the current UTC year.
