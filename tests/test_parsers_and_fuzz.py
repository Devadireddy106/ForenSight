"""Tests for all log parsers, upload MIME/traversal hardening, and fuzz robustness."""

from __future__ import annotations

import json

import pytest

from app.services.demo import build_synthetic_evidence_bundle
from app.services.ingest import EvidenceValidationError, sanitize_filename, sniff_and_validate_evidence
from app.services.parsers import parse_evidence_bytes


def test_all_five_parsers_on_synthetic_and_generic_formats() -> None:
    files, _ = build_synthetic_evidence_bundle(seed=42, baseline_multiplier=1)

    auth_res = parse_evidence_bytes("linux_auth.log", files["linux_auth.log"])
    assert auth_res.detected_format == "linux_auth"
    assert auth_res.parsed_count > 40
    assert auth_res.skipped_count == 0

    web_res = parse_evidence_bytes("nginx_access.log", files["nginx_access.log"])
    assert web_res.detected_format == "web_access"
    assert web_res.parsed_count > 60
    assert web_res.skipped_count == 0

    win_res = parse_evidence_bytes("windows_security_events.csv", files["windows_security_events.csv"])
    assert win_res.detected_format == "windows_evtx_csv"
    actions = {e.action for e in win_res.events}
    assert {"win_logon", "win_special_privileges", "win_process_create", "win_user_created", "win_audit_log_cleared"} <= actions

    eml_res = parse_evidence_bytes("phishing_invoice_lure.eml", files["phishing_invoice_lure.eml"])
    assert eml_res.detected_format == "email_eml"
    assert eml_res.parsed_count == 1
    meta = eml_res.events[0].meta
    assert meta["spf"] == "fail"
    assert meta["reply_to_mismatch"] is True
    assert len(meta["urls"]) >= 1
    assert len(meta["attachments"]) == 1

    # Generic JSON array & NDJSON
    json_payload = json.dumps(
        [
            {"timestamp": "2026-11-20T10:00:00Z", "user": "alice", "src_ip": "10.0.0.2", "action": "api_login", "status": "success"}
        ]
    ).encode("utf-8")
    json_res = parse_evidence_bytes("audit.json", json_payload)
    assert json_res.detected_format == "generic_json"
    assert json_res.parsed_count == 1

    # Generic CSV
    csv_payload = b"timestamp,user,src_ip,action,status\n2026-11-20T10:00:00Z,bob,10.0.0.3,vpn_login,failure\n"
    csv_res = parse_evidence_bytes("vpn.csv", csv_payload)
    assert csv_res.detected_format == "generic_csv"
    assert csv_res.parsed_count == 1


def test_parser_fuzz_malformed_lines_never_crash() -> None:
    garbage_log = (
        b"not a valid syslog line\n"
        b"### ### ###\n"
        b"Nov 99 99:99:99 badhost sshd[1]: invalid date\n"
        b"2026-11-20T10:00:00Z okhost sshd[2]: Accepted password for alice from 10.1.1.2 port 22 ssh2\n"
    )
    res = parse_evidence_bytes("fuzz.log", garbage_log)
    assert res.parsed_count == 1
    assert res.skipped_count == 3

    bad_json = b'{"bad": 1}\nnot-json-at-all\n{"timestamp": "bad-ts"}\n'
    res_j = parse_evidence_bytes("fuzz.json", bad_json)
    assert res_j.parsed_count == 0
    assert res_j.skipped_count == 3


def test_upload_hardening_traversal_and_mime_sniffing() -> None:
    assert sanitize_filename("../../etc/passwd.log") == "passwd.log"
    assert sanitize_filename(r"..\..\..\windows\system32\evil.txt") == "evil.txt"

    with pytest.raises(EvidenceValidationError):
        sniff_and_validate_evidence("malware.exe", b"MZ\x90\x00dummy")

    with pytest.raises(EvidenceValidationError):
        sniff_and_validate_evidence("disguised.log", b"PK\x03\x04zipbomb")

    with pytest.raises(EvidenceValidationError):
        sniff_and_validate_evidence("binary.txt", b"hello\x00world")

    with pytest.raises(EvidenceValidationError):
        sniff_and_validate_evidence("bad.eml", b"just some random text without headers")
