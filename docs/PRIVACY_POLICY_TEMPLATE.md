# Privacy Policy Template

> **DRAFT TEMPLATE — FOR LAWYER REVIEW ONLY.**
> This template is provided as a starting point for organizations self-hosting or operating ForenSight and does NOT constitute legal advice.

**Effective Date:** [INSERT DATE]
**Data Fiduciary / Operator:** [INSERT ORGANIZATION NAME & ADDRESS]
**Grievance Officer / DPO Contact:** [INSERT EMAIL & PHONE]

## 1. Purpose & Scope
This Privacy Policy explains how [Organization Name] processes log files, email headers, and user account data within ForenSight in compliance with the **Digital Personal Data Protection Act, 2023 (DPDP Act)** and the **Information Technology Act, 2000**.

## 2. Data Collected
- **Account Data:** Name, work email address, Argon2id password hash, organization role.
- **Submitted Evidence:** Security logs (`.log`, `.txt`, `.csv`, `.json`) and email artifacts (`.eml`) uploaded by authorized organization personnel for incident triage.
- **Audit & Custody Metadata:** Immutable SHA-256 hash-chained records of logins, uploads, integrity checks, exports, and deletions.

## 3. Local-Only Processing & Security Safeguards
- Uploaded evidence is hashed (SHA-256) and encrypted at rest with AES-256-GCM using per-case keys.
- No evidence is transmitted to external AI/LLM providers or third-party analytics services.
- PII masking (masked IPv4/IPv6 addresses and masked email local parts) is enabled by default on exported triage reports.

## 4. Retention & Deletion
Cases and encrypted evidence are retained for `[ORG_RETENTION_DAYS]` days (or until manually deleted via "Delete Case Now"), subject to mandatory 180-day log preservation requirements under CERT-In Directions (2022) where applicable.

## 5. Data Principal Rights
Under the DPDP Act 2023, Data Principals may request access, correction, or erasure of their personal data by contacting `[Grievance Officer Email]`, subject to lawful forensic preservation obligations.
