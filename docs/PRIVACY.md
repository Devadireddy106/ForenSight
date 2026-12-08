# Privacy & DPDP Act 2023 Alignment Notes

ForenSight is engineered around data minimization and local sovereignty:

1. **100% Local Processing:** Zero external LLM APIs, zero cloud telemetry, and zero third-party browser CDNs. All parsing, `IsolationForest` anomaly scoring, and PDF rendering execute inside your deployment boundary.
2. **PII Masking (ON by Default):** PDF exports and case triage views support one-click masking of IPv4/IPv6 addresses (`185.220.x.x`), email addresses (`a***@domain.com`), and non-system usernames.
3. **Retention & Secure Deletion:** Each organization configures a retention window (`retention_days`, bounded by plan tier). Expired cases and manual "Delete Case Now" requests overwrite encrypted evidence files before unlinking, delete events/findings/metadata, and preserve an immutable `delete` or `retention_purge` entry in the custody ledger.
4. **DPDP Act 2023 Breach Support:** Reports include a dedicated checklist under Section 8(6) of the Digital Personal Data Protection Act, 2023 to help Data Fiduciaries assess notification duties to the Data Protection Board of India and affected Data Principals.
5. **Log Hygiene:** Application logs apply `PrivacySanitizingFilter` to strip accidental emails or IPv4 addresses.
