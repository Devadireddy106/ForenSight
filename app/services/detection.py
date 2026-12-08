"""Rule-based MITRE ATT&CK detectors and IsolationForest ML anomaly detector."""

from __future__ import annotations

import ipaddress
import json
import re
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import lru_cache
from urllib.parse import unquote_plus
from zoneinfo import ZoneInfo

import numpy as np
from sklearn.ensemble import IsolationForest

from app.core.config import get_settings

_SQLI_RE = re.compile(
    r"(?:union\s+(?:all\s+)?select|'\s*or\s+['\d]+=['\d]+|1\s*=\s*1|"
    r"information_schema|sleep\(\s*\d+|benchmark\(|waitfor\s+delay|pg_sleep\(|"
    r"xp_cmdshell|;\s*drop\s+table|\bselect\b.*\bfrom\b)",
    re.IGNORECASE,
)
_XSS_RE = re.compile(
    r"(?:<script\b|</script>|onerror\s*=|onload\s*=|javascript:|alert\(|document\.cookie)",
    re.IGNORECASE,
)
_SCANNER_UA_RE = re.compile(
    r"(?:sqlmap|nikto|gobuster|dirb|dirbuster|nmap|wfuzz|ffuf|nuclei|masscan|acunetix|nessus)",
    re.IGNORECASE,
)
_SUSPICIOUS_PROC_RE = re.compile(
    r"(?:whoami|net\s+user|net\s+localgroup|powershell.*-enc|mimikatz|psexec|"
    r"vssadmin\s+delete|wevtutil\s+cl|certutil\s+-urlcache|bitsadmin|/bin/sh|/bin/bash)",
    re.IGNORECASE,
)
_LOG_CLEAR_CMD_RE = re.compile(
    r"(?:wevtutil\s+cl|clear-eventlog|rm\s+-[rf]*\s+/var/log|truncate\s+.*?/var/log|"
    r"shred\s+.*?/var/log|history\s+-c)",
    re.IGNORECASE,
)
_DANGEROUS_EXTS = {
    ".exe", ".scr", ".js", ".vbs", ".ps1", ".bat", ".cmd", ".hta", ".iso", ".xlsm", ".docm", ".html"
}
_PHISH_LURE_RE = re.compile(
    r"(?:urgent|verify\s+your\s+account|password\s+expir|wire\s+transfer|invoice\s+overdue|"
    r"suspended|reset\s+credentials|bank\s+details)",
    re.IGNORECASE,
)
_IP_URL_RE = re.compile(r"https?://(?:\d{1,3}\.){3}\d{1,3}\b", re.IGNORECASE)


@dataclass(slots=True)
class EventRecord:
    """Lightweight event view passed into detectors and timeline builder."""

    id: int
    timestamp: datetime
    source: str
    host: str
    user: str
    src_ip: str
    action: str
    status: str
    raw_ref: str
    meta: dict[str, object]


@dataclass
class DetectedFinding:
    """Normalized detector output ready for persistence and reporting."""

    detector_id: str
    title: str
    severity: str
    confidence: float
    attack_technique_id: str
    attack_tactic: str
    plain_english_explanation: str
    recommendation: str
    evidence_event_ids: list[int]
    is_ml_anomaly: bool = False
    first_seen: datetime | None = None
    last_seen: datetime | None = None


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is UTC:
        return dt
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


@lru_cache(maxsize=4096)
def _ip_prefix_16(ip_str: str) -> str:
    try:
        addr = ipaddress.ip_address(ip_str)
        if isinstance(addr, ipaddress.IPv4Address):
            parts = ip_str.split(".")
            return f"{parts[0]}.{parts[1]}.0.0/16"
        return ":".join(addr.exploded.split(":")[:2]) + "::/32"
    except ValueError:
        return ip_str


@lru_cache(maxsize=4096)
def _is_private_or_loopback(ip_str: str) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return addr.is_private or addr.is_loopback
    except ValueError:
        return False


def _detect_brute_force(events: list[EventRecord]) -> list[DetectedFinding]:
    findings: list[DetectedFinding] = []
    auth_failures_by_ip: dict[str, list[EventRecord]] = defaultdict(list)

    for ev in events:
        if ev.src_ip and (
            (ev.action in {"ssh_login", "ssh_invalid_user", "win_logon"} and ev.status == "failure")
            or (ev.source in {"generic_csv", "generic_json"} and "login" in ev.action and ev.status == "failure")
        ):
            auth_failures_by_ip[ev.src_ip].append(ev)

    for ip, evs in auth_failures_by_ip.items():
        evs.sort(key=lambda e: e.timestamp)
        distinct_users = {e.user for e in evs if e.user}

        # Sliding 15-minute window check
        window_hit: list[EventRecord] = []
        left = 0
        for right in range(len(evs)):
            while evs[right].timestamp - evs[left].timestamp > timedelta(minutes=15):
                left += 1
            if right - left + 1 >= 5 and len(evs[left : right + 1]) > len(window_hit):
                window_hit = evs[left : right + 1]

        if len(window_hit) >= 5 or len(distinct_users) >= 3:
            is_spray = len(distinct_users) >= 3
            label = "Password Spraying" if is_spray else "Brute-Force Login Attempts"
            sev = "high" if len(evs) >= 10 or is_spray else "medium"
            conf = min(0.96, 0.72 + 0.015 * min(len(evs), 16))
            sample_users = ", ".join(sorted(distinct_users)[:5]) or "unknown"
            findings.append(
                DetectedFinding(
                    detector_id="brute_force",
                    title=f"{label} from {ip}",
                    severity=sev,
                    confidence=round(conf, 2),
                    attack_technique_id="T1110",
                    attack_tactic="Credential Access",
                    plain_english_explanation=(
                        f"Source IP {ip} generated {len(evs)} failed authentication attempts "
                        f"targeting {len(distinct_users) or 1} account(s) ({sample_users}) "
                        f"between {evs[0].timestamp.isoformat()} and {evs[-1].timestamp.isoformat()}."
                    ),
                    recommendation=(
                        f"Block or rate-limit {ip} at the perimeter firewall/fail2ban, verify whether any "
                        "targeted accounts were compromised, and enforce MFA/SSH key-only authentication."
                    ),
                    evidence_event_ids=[e.id for e in evs[:250]],
                    first_seen=evs[0].timestamp,
                    last_seen=evs[-1].timestamp,
                )
            )
    return findings


def _detect_success_after_failures(events: list[EventRecord]) -> list[DetectedFinding]:
    findings: list[DetectedFinding] = []
    by_user: dict[str, list[EventRecord]] = defaultdict(list)

    for ev in events:
        if ev.user and (
            ev.action in {"ssh_login", "ssh_invalid_user", "win_logon"}
            or (ev.source in {"generic_csv", "generic_json"} and "login" in ev.action)
        ):
            by_user[ev.user].append(ev)

    for user, evs in by_user.items():
        evs.sort(key=lambda e: e.timestamp)
        recent_failures: list[EventRecord] = []
        for ev in evs:
            if ev.status == "failure":
                recent_failures.append(ev)
            elif ev.status == "success":
                cutoff = ev.timestamp - timedelta(minutes=60)
                prior = [f for f in recent_failures if f.timestamp >= cutoff]
                if len(prior) >= 3:
                    prior_ips = sorted({f.src_ip for f in prior if f.src_ip})
                    ev_ids = [f.id for f in prior[-20:]] + [ev.id]
                    findings.append(
                        DetectedFinding(
                            detector_id="success_after_failures",
                            title=f"Successful Login After Repeated Failures for '{user}'",
                            severity="critical",
                            confidence=0.92,
                            attack_technique_id="T1078",
                            attack_tactic="Initial Access",
                            plain_english_explanation=(
                                f"Account '{user}' recorded {len(prior)} failed login attempt(s) "
                                f"(from {', '.join(prior_ips) or 'unknown IP'}) within 60 minutes "
                                f"before a successful login from {ev.src_ip or 'unknown IP'} at "
                                f"{ev.timestamp.isoformat()}. This strongly suggests password guessing succeeded."
                            ),
                            recommendation=(
                                f"Immediately revoke active sessions for '{user}', reset credentials, "
                                "audit all post-login commands, and check for persistence mechanisms."
                            ),
                            evidence_event_ids=ev_ids,
                            first_seen=prior[0].timestamp,
                            last_seen=ev.timestamp,
                        )
                    )
                    recent_failures.clear()
    return findings


def _detect_login_new_ip(events: list[EventRecord]) -> list[DetectedFinding]:
    findings: list[DetectedFinding] = []
    success_by_user: dict[str, list[EventRecord]] = defaultdict(list)

    for ev in events:
        if (
            ev.user
            and ev.src_ip
            and ev.status == "success"
            and ev.action in {"ssh_login", "win_logon"}
        ):
            success_by_user[ev.user].append(ev)

    for user, evs in success_by_user.items():
        if len(evs) < 2:
            continue
        evs.sort(key=lambda e: e.timestamp)
        prefix_counts = Counter(_ip_prefix_16(e.src_ip) for e in evs)
        if len(prefix_counts) < 2:
            continue

        # Identify baseline prefix (earliest/most frequent) and anomalous newly seen prefix(es)
        baseline_prefix, _ = prefix_counts.most_common(1)[0]
        novel_evs = [
            e
            for e in evs
            if _ip_prefix_16(e.src_ip) != baseline_prefix and not _is_private_or_loopback(e.src_ip)
        ]
        # Fallback if all IPs are private ranges (e.g., VPN / lab environment)
        if not novel_evs:
            first_prefix = _ip_prefix_16(evs[0].src_ip)
            novel_evs = [e for e in evs[1:] if _ip_prefix_16(e.src_ip) != first_prefix]
            baseline_prefix = first_prefix

        if novel_evs:
            novel_ips = sorted({e.src_ip for e in novel_evs})
            findings.append(
                DetectedFinding(
                    detector_id="login_new_ip",
                    title=f"Login from Unfamiliar IP Range for '{user}'",
                    severity="medium",
                    confidence=0.76,
                    attack_technique_id="T1078",
                    attack_tactic="Initial Access",
                    plain_english_explanation=(
                        f"User '{user}' typically authenticated from {baseline_prefix}, but logged in "
                        f"from new IP(s) {', '.join(novel_ips[:5])} outside that network range."
                    ),
                    recommendation=(
                        f"Confirm with '{user}' whether the login from {', '.join(novel_ips[:3])} "
                        "was authorized (VPN/travel). If unrecognized, rotate credentials immediately."
                    ),
                    evidence_event_ids=[e.id for e in novel_evs[:50]],
                    first_seen=novel_evs[0].timestamp,
                    last_seen=novel_evs[-1].timestamp,
                )
            )
    return findings


def _detect_off_hours_login(events: list[EventRecord]) -> list[DetectedFinding]:
    settings = get_settings()
    try:
        tz = ZoneInfo(settings.BUSINESS_TIMEZONE)
    except Exception:
        tz = UTC

    start_h = settings.BUSINESS_HOURS_START
    end_h = settings.BUSINESS_HOURS_END

    off_hours_by_user: dict[str, list[EventRecord]] = defaultdict(list)
    for ev in events:
        if ev.status == "success" and ev.action in {"ssh_login", "win_logon"}:
            local_dt = _ensure_utc(ev.timestamp).astimezone(tz)
            if local_dt.hour < start_h or local_dt.hour >= end_h:
                off_hours_by_user[ev.user or "unknown"].append(ev)

    findings: list[DetectedFinding] = []
    for user, evs in off_hours_by_user.items():
        evs.sort(key=lambda e: e.timestamp)
        # Skip low-signal single internal service noise if too common; otherwise report clearly
        ips = sorted({e.src_ip for e in evs if e.src_ip})
        sample_local = _ensure_utc(evs[0].timestamp).astimezone(tz).strftime("%Y-%m-%d %H:%M %Z")
        findings.append(
            DetectedFinding(
                detector_id="off_hours_login",
                title=f"Off-Hours Successful Login by '{user}'",
                severity="medium",
                confidence=0.70,
                attack_technique_id="T1078",
                attack_tactic="Initial Access",
                plain_english_explanation=(
                    f"{len(evs)} successful login(s) for '{user}' occurred outside normal business hours "
                    f"({start_h:02d}:00–{end_h:02d}:00 {settings.BUSINESS_TIMEZONE}), e.g. at {sample_local} "
                    f"from {', '.join(ips[:4]) or 'local/unknown IP'}."
                ),
                recommendation=(
                    f"Verify if '{user}' was scheduled for off-hours maintenance. Correlate with "
                    "new IP or privilege escalation alerts."
                ),
                evidence_event_ids=[e.id for e in evs[:50]],
                first_seen=evs[0].timestamp,
                last_seen=evs[-1].timestamp,
            )
        )
    return findings


def _detect_privilege_escalation(events: list[EventRecord]) -> list[DetectedFinding]:
    matched: list[EventRecord] = []
    reasons: list[str] = []

    for ev in events:
        if ev.action in {"sudo_exec", "su_exec"}:
            cmd = str(ev.meta.get("command", ""))
            target = str(ev.meta.get("target_user", ""))
            if target == "root" or _SUSPICIOUS_PROC_RE.search(cmd) or ev.action == "su_exec":
                matched.append(ev)
                reasons.append(f"{ev.user or 'user'} -> {target or 'root'}: {cmd[:60] or ev.action}")
        elif ev.action == "win_special_privileges":
            u = (ev.user or "").lower()
            if u and not u.endswith("$") and u not in {"system", "local service", "network service"}:
                matched.append(ev)
                reasons.append(f"4672 special privileges assigned to {ev.user}")
        elif ev.action == "win_process_create":
            proc = str(ev.meta.get("process_name", ""))
            cmd = str(ev.meta.get("command_line", ""))
            if _SUSPICIOUS_PROC_RE.search(f"{proc} {cmd}"):
                matched.append(ev)
                reasons.append(f"4688 suspicious process: {(cmd or proc)[:70]}")

    if not matched:
        return []

    matched.sort(key=lambda e: e.timestamp)
    users = sorted({e.user for e in matched if e.user})
    return [
        DetectedFinding(
            detector_id="privilege_escalation",
            title=f"Privilege Escalation / Elevated Execution ({len(matched)} event(s))",
            severity="high",
            confidence=0.86,
            attack_technique_id="T1548",
            attack_tactic="Privilege Escalation",
            plain_english_explanation=(
                f"Detected {len(matched)} elevated privilege event(s) involving user(s) "
                f"{', '.join(users[:5]) or 'unknown'}. Examples: {'; '.join(reasons[:3])}."
            ),
            recommendation=(
                "Inspect sudoers/Administrator group membership, validate every elevated command, "
                "and isolate affected hosts if unauthorized escalation is confirmed."
            ),
            evidence_event_ids=[e.id for e in matched[:100]],
            first_seen=matched[0].timestamp,
            last_seen=matched[-1].timestamp,
        )
    ]


def _detect_web_sqli_xss(events: list[EventRecord]) -> list[DetectedFinding]:
    sqli_evs: list[EventRecord] = []
    xss_evs: list[EventRecord] = []

    for ev in events:
        if ev.action != "http_request":
            continue
        raw_path = str(ev.meta.get("path", ""))
        decoded = unquote_plus(raw_path)
        if _SQLI_RE.search(decoded):
            sqli_evs.append(ev)
        if _XSS_RE.search(decoded):
            xss_evs.append(ev)

    findings: list[DetectedFinding] = []
    if sqli_evs:
        sqli_evs.sort(key=lambda e: e.timestamp)
        ips = sorted({e.src_ip for e in sqli_evs if e.src_ip})
        sample_path = str(sqli_evs[0].meta.get("path", ""))[:100]
        findings.append(
            DetectedFinding(
                detector_id="web_sqli",
                title=f"SQL Injection (SQLi) Attack Patterns ({len(sqli_evs)} requests)",
                severity="critical",
                confidence=0.93,
                attack_technique_id="T1190",
                attack_tactic="Initial Access",
                plain_english_explanation=(
                    f"Detected {len(sqli_evs)} HTTP requests containing SQL injection payloads "
                    f"from IP(s) {', '.join(ips[:5])}. Sample URI: '{sample_path}'."
                ),
                recommendation=(
                    "Review application database query logs for data exfiltration, patch vulnerable endpoints "
                    "using parameterized queries, and block offending IPs on WAF/reverse proxy."
                ),
                evidence_event_ids=[e.id for e in sqli_evs[:150]],
                first_seen=sqli_evs[0].timestamp,
                last_seen=sqli_evs[-1].timestamp,
            )
        )

    if xss_evs:
        xss_evs.sort(key=lambda e: e.timestamp)
        ips = sorted({e.src_ip for e in xss_evs if e.src_ip})
        sample_path = str(xss_evs[0].meta.get("path", ""))[:100]
        findings.append(
            DetectedFinding(
                detector_id="web_xss",
                title=f"Cross-Site Scripting (XSS) Probe Patterns ({len(xss_evs)} requests)",
                severity="high",
                confidence=0.88,
                attack_technique_id="T1190",
                attack_tactic="Initial Access",
                plain_english_explanation=(
                    f"Detected {len(xss_evs)} HTTP requests containing XSS script payloads "
                    f"from IP(s) {', '.join(ips[:5])}. Sample URI: '{sample_path}'."
                ),
                recommendation=(
                    "Verify output encoding and Content-Security-Policy on affected web routes, "
                    "and inspect whether any payloads were stored in application databases."
                ),
                evidence_event_ids=[e.id for e in xss_evs[:150]],
                first_seen=xss_evs[0].timestamp,
                last_seen=xss_evs[-1].timestamp,
            )
        )
    return findings


def _detect_web_scanner(events: list[EventRecord]) -> list[DetectedFinding]:
    by_ip: dict[str, list[EventRecord]] = defaultdict(list)
    for ev in events:
        if ev.action == "http_request" and ev.src_ip:
            by_ip[ev.src_ip].append(ev)

    findings: list[DetectedFinding] = []
    for ip, evs in by_ip.items():
        evs.sort(key=lambda e: e.timestamp)
        error_evs = [
            e for e in evs if int(e.meta.get("http_status", 200)) in {401, 403, 404}
        ]
        distinct_error_paths = {str(e.meta.get("path", "")) for e in error_evs}
        scanner_ua_evs = [
            e for e in evs if _SCANNER_UA_RE.search(str(e.meta.get("user_agent", "")))
        ]

        if len(distinct_error_paths) >= 8 or scanner_ua_evs:
            hit_evs = scanner_ua_evs or error_evs
            uas = sorted(
                {str(e.meta.get("user_agent", "")) for e in scanner_ua_evs if e.meta.get("user_agent")}
            )
            findings.append(
                DetectedFinding(
                    detector_id="web_scanner",
                    title=f"Automated Web Scanning / Directory Enumeration from {ip}",
                    severity="medium",
                    confidence=0.89 if scanner_ua_evs else 0.80,
                    attack_technique_id="T1595",
                    attack_tactic="Reconnaissance",
                    plain_english_explanation=(
                        f"Source IP {ip} probed {len(distinct_error_paths)} distinct missing/restricted web paths "
                        f"({len(error_evs)} HTTP 401/403/404 responses)"
                        + (f" using scanner User-Agent(s): {', '.join(uas[:3])}." if uas else ".")
                    ),
                    recommendation=(
                        f"Rate-limit or block {ip}, confirm sensitive files (/.env, /admin, backups) "
                        "are not exposed, and review subsequent requests from this IP for exploitation."
                    ),
                    evidence_event_ids=[e.id for e in hit_evs[:150]],
                    first_seen=hit_evs[0].timestamp,
                    last_seen=hit_evs[-1].timestamp,
                )
            )
    return findings


def _detect_log_clearing(events: list[EventRecord]) -> list[DetectedFinding]:
    matched = [
        ev
        for ev in events
        if ev.action in {"win_audit_log_cleared", "log_clear_attempt"}
        or _LOG_CLEAR_CMD_RE.search(
            f"{ev.meta.get('command', '')} {ev.meta.get('command_line', '')}"
        )
    ]
    if not matched:
        return []
    matched.sort(key=lambda e: e.timestamp)
    hosts = sorted({e.host for e in matched if e.host})
    users = sorted({e.user for e in matched if e.user})
    return [
        DetectedFinding(
            detector_id="log_clearing",
            title=f"Audit Log Clearing / Defense Evasion ({len(matched)} event(s))",
            severity="critical",
            confidence=0.95,
            attack_technique_id="T1070",
            attack_tactic="Defense Evasion",
            plain_english_explanation=(
                f"Detected {len(matched)} audit log clearing or tampering event(s) "
                f"on host(s) {', '.join(hosts) or 'unknown'} by account(s) {', '.join(users) or 'unknown'} "
                "(e.g., Windows Event ID 1102 or log deletion command). Attackers clear logs to hide intrusion tracks."
            ),
            recommendation=(
                "Preserve secondary/remote syslog or SIEM copies immediately, treat host as compromised, "
                "and initiate full forensic disk/memory acquisition before remediation."
            ),
            evidence_event_ids=[e.id for e in matched[:50]],
            first_seen=matched[0].timestamp,
            last_seen=matched[-1].timestamp,
        )
    ]


def _detect_account_creation(events: list[EventRecord]) -> list[DetectedFinding]:
    matched = [
        ev for ev in events if ev.action in {"win_user_created", "user_created"}
    ]
    if not matched:
        return []
    matched.sort(key=lambda e: e.timestamp)
    accounts = sorted({e.user for e in matched if e.user})
    return [
        DetectedFinding(
            detector_id="suspicious_account_creation",
            title=f"New Local/Domain Account Created ({', '.join(accounts[:4]) or len(matched)})",
            severity="high",
            confidence=0.84,
            attack_technique_id="T1136",
            attack_tactic="Persistence",
            plain_english_explanation=(
                f"Detected creation of {len(matched)} new account(s): {', '.join(accounts[:6]) or 'unknown'}. "
                "Adversaries frequently create backdoor accounts to maintain persistent access."
            ),
            recommendation=(
                "Verify with IT administration whether these accounts were authorized via change ticket. "
                "Disable or remove unauthorized accounts immediately."
            ),
            evidence_event_ids=[e.id for e in matched[:50]],
            first_seen=matched[0].timestamp,
            last_seen=matched[-1].timestamp,
        )
    ]


def _detect_phishing_eml(events: list[EventRecord]) -> list[DetectedFinding]:
    findings: list[DetectedFinding] = []
    for ev in events:
        if ev.source != "email_eml":
            continue
        anomalies: list[str] = []
        spf = str(ev.meta.get("spf", "unknown")).lower()
        dkim = str(ev.meta.get("dkim", "unknown")).lower()
        dmarc = str(ev.meta.get("dmarc", "unknown")).lower()

        if spf in {"fail", "softfail"}:
            anomalies.append(f"SPF={spf}")
        if dkim == "fail":
            anomalies.append("DKIM=fail")
        if dmarc == "fail":
            anomalies.append("DMARC=fail")
        if ev.meta.get("reply_to_mismatch"):
            anomalies.append(
                f"Reply-To domain ({ev.meta.get('reply_to_domain')}) mismatches From ({ev.meta.get('from_domain')})"
            )
        if ev.meta.get("return_path_mismatch"):
            anomalies.append(
                f"Return-Path domain ({ev.meta.get('return_path_domain')}) mismatches From ({ev.meta.get('from_domain')})"
            )

        urls = list(ev.meta.get("urls") or [])  # type: ignore[arg-type]
        ip_urls = [u for u in urls if _IP_URL_RE.search(str(u))]
        if ip_urls:
            anomalies.append(f"IP-literal URL ({ip_urls[0]})")

        attachments = list(ev.meta.get("attachments") or [])  # type: ignore[arg-type]
        risky_atts = []
        for att in attachments:
            if isinstance(att, dict):
                fname = str(att.get("filename", "")).lower()
                if any(fname.endswith(ext) for ext in _DANGEROUS_EXTS):
                    risky_atts.append(f"{att.get('filename')} (sha256:{str(att.get('sha256', ''))[:12]}...)")
        if risky_atts:
            anomalies.append(f"Risky attachment(s): {', '.join(risky_atts)}")

        subject = str(ev.meta.get("subject", ""))
        if _PHISH_LURE_RE.search(subject):
            anomalies.append("Urgent credential/financial lure in Subject")

        if anomalies:
            sev = "high" if len(anomalies) >= 2 or risky_atts else "medium"
            conf = min(0.95, 0.65 + 0.08 * len(anomalies))
            findings.append(
                DetectedFinding(
                    detector_id="phishing_headers",
                    title=f"Phishing Email Header & Payload Anomalies ({subject[:55] or ev.raw_ref})",
                    severity=sev,
                    confidence=round(conf, 2),
                    attack_technique_id="T1566",
                    attack_tactic="Initial Access",
                    plain_english_explanation=(
                        f"Email '{subject[:80]}' (from {ev.meta.get('from', 'unknown')}) triggered "
                        f"{len(anomalies)} phishing indicator(s): {'; '.join(anomalies)}."
                    ),
                    recommendation=(
                        "Quarantine the email across all mailboxes, block sender domain/IP, "
                        "check if any recipient clicked embedded URLs or opened attachments, and reset exposed credentials."
                    ),
                    evidence_event_ids=[ev.id],
                    first_seen=ev.timestamp,
                    last_seen=ev.timestamp,
                )
            )
    return findings


def _detect_ml_anomalies(events: list[EventRecord]) -> list[DetectedFinding]:
    """Run IsolationForest over 10-minute per-source behavioral feature windows."""
    if len(events) < 20:
        return []

    settings = get_settings()
    try:
        tz = ZoneInfo(settings.BUSINESS_TIMEZONE)
    except Exception:
        tz = UTC

    # Group into 10-minute UTC buckets per source entity
    buckets: dict[tuple[str, datetime], list[EventRecord]] = defaultdict(list)
    for ev in events:
        entity = ev.src_ip or ev.user or ev.host or "unknown"
        ts = _ensure_utc(ev.timestamp)
        bucket_ts = ts.replace(minute=(ts.minute // 10) * 10, second=0, microsecond=0)
        buckets[(entity, bucket_ts)].append(ev)

    if len(buckets) < 8:
        return []

    keys: list[tuple[str, datetime]] = []
    rows: list[list[float]] = []
    bucket_lists: list[list[EventRecord]] = []
    hour_cache: dict[datetime, float] = {}
    fail_statuses = {"failure", "cleared"}

    for key, evs in buckets.items():
        bucket_ts = key[1]
        local_hour = hour_cache.get(bucket_ts)
        if local_hour is None:
            local_hour = float(bucket_ts.astimezone(tz).hour)
            hour_cache[bucket_ts] = local_hour

        n_evs = len(evs)
        if n_evs == 1:
            e = evs[0]
            total = 1.0
            failure_ratio = 1.0 if e.status in fail_statuses else 0.0
            unique_paths = 1.0
        else:
            total = float(n_evs)
            failures = sum(1 for e in evs if e.status in fail_statuses)
            failure_ratio = failures / total
            targets = {
                str(e.meta.get("path") or e.user or e.action) for e in evs
            }
            unique_paths = float(len(targets))

        keys.append(key)
        rows.append([total, failure_ratio, unique_paths, local_hour])
        bucket_lists.append(evs)

    x = np.array(rows, dtype=float)
    model = IsolationForest(
        n_estimators=50,
        contamination=0.08,
        random_state=42,
    )
    model.fit(x)
    scores = model.decision_function(x)
    preds = np.where(scores < 0, -1, 1)

    medians = np.median(x, axis=0)
    q75, q25 = np.percentile(x, [75, 25], axis=0)
    iqr = np.maximum(q75 - q25, np.array([1.0, 0.1, 1.0, 2.0]))

    feature_names = ["request_rate", "failure_ratio", "unique_paths", "hour_of_day"]
    findings: list[DetectedFinding] = []

    outlier_indices = [i for i, p in enumerate(preds) if p == -1]
    # Keep top 5 highest-severity outlier windows so UI stays focused and explainable
    outlier_indices.sort(key=lambda idx: float(scores[idx]))

    for idx in outlier_indices[:5]:
        entity, bucket_ts = keys[idx]
        evs = bucket_lists[idx]
        feat_vals = x[idx]
        z_devs = np.abs(feat_vals - medians) / iqr
        top_order = np.argsort(-z_devs)[:3]

        contrib_parts = []
        for fi in top_order:
            name = feature_names[int(fi)]
            val = feat_vals[int(fi)]
            med = medians[int(fi)]
            if name == "failure_ratio":
                contrib_parts.append(f"{name}={val:.2f} (baseline median {med:.2f})")
            else:
                contrib_parts.append(f"{name}={int(round(val))} (baseline median {int(round(med))})")

        findings.append(
            DetectedFinding(
                detector_id="ml_isolation_forest",
                title=f"ML Anomaly Signal: Unusual Activity Window for '{entity}'",
                severity="info",
                confidence=round(min(0.85, max(0.45, 0.65 - float(scores[idx]))), 2),
                attack_technique_id="ML-ANOMALY",
                attack_tactic="Statistical Anomaly (Triage Signal Only)",
                is_ml_anomaly=True,
                plain_english_explanation=(
                    f"ANOMALY SIGNAL (NOT PROOF OF COMPROMISE): IsolationForest flagged the 10-minute window "
                    f"starting {bucket_ts.isoformat()} for source '{entity}' ({len(evs)} events) as a statistical outlier "
                    f"relative to case baseline. Top contributing features: {'; '.join(contrib_parts)}."
                ),
                recommendation=(
                    "Review the events in this window alongside rule-based MITRE ATT&CK findings to determine "
                    "whether this statistical spike reflects benign batch traffic or attacker activity."
                ),
                evidence_event_ids=[e.id for e in evs[:100]],
                first_seen=min(e.timestamp for e in evs),
                last_seen=max(e.timestamp for e in evs),
            )
        )
    return findings


def run_all_detectors(events: list[EventRecord]) -> list[DetectedFinding]:
    """Run all 10 rule-based detectors plus the IsolationForest ML anomaly detector."""
    if not events:
        return []

    findings: list[DetectedFinding] = []
    findings.extend(_detect_brute_force(events))
    findings.extend(_detect_success_after_failures(events))
    findings.extend(_detect_login_new_ip(events))
    findings.extend(_detect_off_hours_login(events))
    findings.extend(_detect_privilege_escalation(events))
    findings.extend(_detect_web_sqli_xss(events))
    findings.extend(_detect_web_scanner(events))
    findings.extend(_detect_log_clearing(events))
    findings.extend(_detect_account_creation(events))
    findings.extend(_detect_phishing_eml(events))
    findings.extend(_detect_ml_anomalies(events))

    severity_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda f: (severity_rank.get(f.severity, 5), -f.confidence))
    return findings


def deserialize_meta(meta_json: str) -> dict[str, object]:
    """Fast safe helper to parse event metadata JSON."""
    if not meta_json or meta_json == "{}":
        return {}
    try:
        loaded = json.loads(meta_json)
        return loaded if isinstance(loaded, dict) else {}
    except json.JSONDecodeError:
        return {}
