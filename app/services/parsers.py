"""Log parsers normalizing heterogeneous security evidence into a single Event schema."""

from __future__ import annotations

import csv
import email
import email.policy
import hashlib
import io
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta, timezone
from email.utils import parseaddr, parsedate_to_datetime
from functools import lru_cache
from pathlib import Path

from app.core.config import get_settings

_MONTHS: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

# Syslog / auth.log patterns
_SYSLOG_CLASSIC_RE = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\s\[]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)
_SYSLOG_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[^:\s\[]+)(?:\[\d+\])?:\s*(?P<msg>.*)$"
)

_SSH_FAILED_RE = re.compile(
    r"Failed\s+\S+\s+for\s+(?:invalid\s+user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)
_SSH_INVALID_USER_RE = re.compile(
    r"Invalid\s+user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)"
)
_SUDO_RE = re.compile(
    r"^(?P<user>\S+)\s*:\s*.*?USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
_SU_RE = re.compile(
    r"(?:Successful su for|pam_unix\(su:session\): session opened for user)\s+"
    r"(?P<target>\S+)\s+(?:by\s+(?P<user>\S+)|.*?\(uid=\d+\))"
)
_USERADD_RE = re.compile(r"new user:\s*name=(?P<user>[^,\s]+)")
_LOG_TAMPER_RE = re.compile(
    r"(?:rm\s+-[rf]*\s+/var/log|truncate\s+.*?/var/log|shred\s+.*?/var/log|history\s+-c|wevtutil\s+cl)",
    re.IGNORECASE,
)

# Apache / Nginx Combined/Common Log Format
_WEB_LOG_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[\d.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)
_WEB_TS_RE = re.compile(
    r"^(?P<day>\d{2})/(?P<mon>[A-Za-z]{3})/(?P<year>\d{4}):"
    r"(?P<hour>\d{2}):(?P<minute>\d{2}):(?P<second>\d{2})\s+"
    r"(?P<tz>[+-]\d{4})$"
)

_IPV4_EXTRACT_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_URL_EXTRACT_RE = re.compile(r"https?://[^\s<>\"'()]+", re.IGNORECASE)
_SPF_RE = re.compile(r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I)
_DKIM_RE = re.compile(r"\bdkim=(pass|fail|neutral|none|temperror|permerror)\b", re.I)
_DMARC_RE = re.compile(r"\bdmarc=(pass|fail|bestguesspass|none)\b", re.I)


@dataclass(slots=True)
class NormalizedEvent:
    """Single normalized forensic event across all log sources."""

    timestamp: datetime
    source: str
    host: str
    user: str
    src_ip: str
    action: str
    status: str
    raw_ref: str
    meta: dict[str, object] = field(default_factory=dict)


@dataclass
class ParseResult:
    """Result returned after parsing a single evidence file."""

    events: list[NormalizedEvent]
    parsed_count: int
    skipped_count: int
    detected_format: str
    notes: list[str] = field(default_factory=list)


@lru_cache(maxsize=64)
def _get_fixed_tz(tz_raw: str) -> timezone:
    sign = 1 if tz_raw[0] == "+" else -1
    return timezone(sign * timedelta(hours=int(tz_raw[1:3]), minutes=int(tz_raw[3:5])))


def _fast_parse_web_timestamp(ts_str: str) -> datetime | None:
    m = _WEB_TS_RE.match(ts_str.strip())
    if not m:
        return None
    mon_str = m.group("mon")
    mon = _MONTHS.get(mon_str) or _MONTHS.get(mon_str.title())
    if mon is None:
        return None
    tz_raw = m.group("tz")
    if tz_raw == "+0000" or tz_raw == "-0000":
        return datetime(
            int(m.group("year")),
            mon,
            int(m.group("day")),
            int(m.group("hour")),
            int(m.group("minute")),
            int(m.group("second")),
            tzinfo=UTC,
        )
    dt = datetime(
        int(m.group("year")),
        mon,
        int(m.group("day")),
        int(m.group("hour")),
        int(m.group("minute")),
        int(m.group("second")),
        tzinfo=_get_fixed_tz(tz_raw),
    )
    return dt.astimezone(UTC)


def parse_flexible_timestamp(raw: str | None, default_year: int | None = None) -> datetime | None:
    """Parse common ISO-8601, syslog, Windows CSV, or HTTP timestamps into UTC."""
    if not raw:
        return None
    text = raw.strip()
    if not text:
        return None

    if text.endswith("Z"):
        text_iso = text[:-1] + "+00:00"
    else:
        text_iso = text
    try:
        dt = datetime.fromisoformat(text_iso)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except ValueError:
        pass

    web_dt = _fast_parse_web_timestamp(text)
    if web_dt is not None:
        return web_dt

    for fmt in (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M:%S.%f",
        "%m/%d/%Y %I:%M:%S %p",
        "%m/%d/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M:%S",
        "%d-%m-%Y %H:%M:%S",
    ):
        try:
            return datetime.strptime(text, fmt).replace(tzinfo=UTC)
        except ValueError:
            continue

    try:
        dt = parsedate_to_datetime(text)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=UTC)
        return dt.astimezone(UTC)
    except (TypeError, ValueError, IndexError):
        dt = None

    if default_year is not None:
        parts = text.split()
        if len(parts) == 3 and parts[0] in _MONTHS:
            try:
                hms = parts[2].split(":")
                return datetime(
                    default_year,
                    _MONTHS[parts[0]],
                    int(parts[1]),
                    int(hms[0]),
                    int(hms[1]),
                    int(hms[2]),
                    tzinfo=UTC,
                )
            except Exception:
                return None
    return None


def _parse_linux_auth_lines(lines: list[str], filename: str) -> ParseResult:
    events: list[NormalizedEvent] = []
    skipped = 0
    default_year = datetime.now(UTC).year
    max_lines = get_settings().MAX_PARSE_LINES

    for idx, raw_line in enumerate(lines[:max_lines], start=1):
        line = raw_line.strip()
        if not line:
            continue

        ts: datetime | None = None
        host = ""
        proc = ""
        msg = ""

        m_iso = _SYSLOG_ISO_RE.match(line)
        if m_iso:
            ts_raw = m_iso.group("ts")
            try:
                dt = datetime.fromisoformat(ts_raw)
                ts = dt if dt.tzinfo is UTC else (dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt.astimezone(UTC))
            except ValueError:
                ts = parse_flexible_timestamp(ts_raw)
            host = m_iso.group("host")
            proc = m_iso.group("proc")
            msg = m_iso.group("msg")
        else:
            m_cls = _SYSLOG_CLASSIC_RE.match(line)
            if m_cls:
                mon = _MONTHS.get(m_cls.group("mon"))
                if mon is not None:
                    try:
                        ts = datetime(
                            default_year,
                            mon,
                            int(m_cls.group("day")),
                            int(m_cls.group("hour")),
                            int(m_cls.group("minute")),
                            int(m_cls.group("second")),
                            tzinfo=UTC,
                        )
                    except ValueError:
                        ts = None
                host = m_cls.group("host")
                proc = m_cls.group("proc")
                msg = m_cls.group("msg")

        if ts is None:
            skipped += 1
            continue

        user = ""
        src_ip = ""
        action = "syslog_event"
        status = "info"
        meta: dict[str, object] = {"process": proc}

        if m_fail := _SSH_FAILED_RE.search(msg):
            user = m_fail.group("user")
            src_ip = m_fail.group("ip")
            action = "ssh_login"
            status = "failure"
        elif m_acc := _SSH_ACCEPTED_RE.search(msg):
            user = m_acc.group("user")
            src_ip = m_acc.group("ip")
            action = "ssh_login"
            status = "success"
            meta["auth_method"] = m_acc.group("method")
        elif m_inv := _SSH_INVALID_USER_RE.search(msg):
            user = m_inv.group("user")
            src_ip = m_inv.group("ip")
            action = "ssh_invalid_user"
            status = "failure"
        elif "sudo" in proc.lower() and (m_sudo := _SUDO_RE.search(msg)):
            user = m_sudo.group("user")
            action = "sudo_exec"
            status = "success"
            meta["target_user"] = m_sudo.group("target")
            meta["command"] = m_sudo.group("cmd").strip()[:200]
        elif m_su := _SU_RE.search(msg):
            user = (m_su.group("user") or "unknown").strip("()")
            action = "su_exec"
            status = "success"
            meta["target_user"] = m_su.group("target")
        elif "useradd" in proc.lower() or "adduser" in proc.lower():
            if m_ua := _USERADD_RE.search(msg):
                user = m_ua.group("user")
                action = "user_created"
                status = "created"
        elif _LOG_TAMPER_RE.search(msg):
            action = "log_clear_attempt"
            status = "cleared"
            meta["command"] = msg[:200]
            if m_sudo := _SUDO_RE.search(msg):
                user = m_sudo.group("user")
        else:
            ip_match = _IPV4_EXTRACT_RE.search(msg)
            if ip_match:
                src_ip = ip_match.group(0)

        events.append(
            NormalizedEvent(
                timestamp=ts,
                source="linux_auth",
                host=host[:128],
                user=user[:128],
                src_ip=src_ip[:64],
                action=action,
                status=status,
                raw_ref=f"{filename}:L{idx}",
                meta=meta,
            )
        )

    notes = []
    if len(lines) > max_lines:
        notes.append(f"Truncated parsing at MAX_PARSE_LINES={max_lines}.")
    return ParseResult(
        events=events,
        parsed_count=len(events),
        skipped_count=skipped,
        detected_format="linux_auth",
        notes=notes,
    )


def _parse_web_access_lines(lines: list[str], filename: str) -> ParseResult:
    events: list[NormalizedEvent] = []
    skipped = 0
    max_lines = get_settings().MAX_PARSE_LINES

    for idx, raw_line in enumerate(lines[:max_lines], start=1):
        line = raw_line.strip()
        if not line:
            continue
        m = _WEB_LOG_RE.match(line)
        if not m:
            skipped += 1
            continue

        ts = _fast_parse_web_timestamp(m.group("ts"))
        if ts is None:
            skipped += 1
            continue

        code = int(m.group("status"))
        raw_user = m.group("user")
        user = "" if raw_user == "-" else raw_user
        path = m.group("path")
        ua = m.group("ua") or ""

        events.append(
            NormalizedEvent(
                timestamp=ts,
                source="web_access",
                host="web-server",
                user=user[:128],
                src_ip=m.group("ip")[:64],
                action="http_request",
                status="failure" if code >= 400 else "success",
                raw_ref=f"{filename}:L{idx}",
                meta={
                    "method": m.group("method"),
                    "path": path[:512],
                    "http_status": code,
                    "user_agent": ua[:256],
                },
            )
        )

    return ParseResult(
        events=events,
        parsed_count=len(events),
        skipped_count=skipped,
        detected_format="web_access",
    )


def _pick(row_lower: dict[str, str], keys: tuple[str, ...]) -> str:
    for k in keys:
        val = row_lower.get(k)
        if val is not None and val.strip() and val.strip() != "-":
            return val.strip()
    return ""


def _parse_csv_content(text: str, filename: str) -> ParseResult:
    max_lines = get_settings().MAX_PARSE_LINES
    reader = csv.DictReader(io.StringIO(text))
    if not reader.fieldnames:
        return ParseResult(
            events=[], parsed_count=0, skipped_count=1, detected_format="csv", notes=["No CSV header"]
        )

    lower_fields = {f.strip().lower() for f in reader.fieldnames if f}
    is_windows = bool(
        lower_fields & {"eventid", "event id", "id", "timecreated", "targetusername"}
    )

    events: list[NormalizedEvent] = []
    skipped = 0

    for idx, row in enumerate(reader, start=2):
        if idx > max_lines:
            break
        row_lower = {
            (k or "").strip().lower(): (v or "").strip()
            for k, v in row.items()
            if k is not None
        }

        ts_raw = _pick(
            row_lower,
            ("timecreated", "date and time", "timestamp", "timegenerated", "time", "created_at"),
        )
        ts = parse_flexible_timestamp(ts_raw)
        if ts is None:
            skipped += 1
            continue

        if is_windows:
            eid = _pick(row_lower, ("eventid", "event id", "id", "event_id"))
            host = _pick(row_lower, ("machinename", "computer", "host", "workstationname"))
            user = _pick(
                row_lower, ("targetusername", "subjectusername", "account name", "user", "username")
            )
            src_ip = _pick(
                row_lower,
                ("ipaddress", "source network address", "client address", "src_ip", "sourceip"),
            )
            proc = _pick(row_lower, ("newprocessname", "processname", "process"))
            cmdline = _pick(row_lower, ("commandline", "command", "message", "taskcategory"))

            action_map = {
                "4624": ("win_logon", "success"),
                "4625": ("win_logon", "failure"),
                "4672": ("win_special_privileges", "success"),
                "4688": ("win_process_create", "info"),
                "4720": ("win_user_created", "created"),
                "1102": ("win_audit_log_cleared", "cleared"),
            }
            action, status = action_map.get(eid, (f"win_event_{eid or 'unknown'}", "info"))
            events.append(
                NormalizedEvent(
                    timestamp=ts,
                    source="windows_evtx_csv",
                    host=host[:128],
                    user=user[:128],
                    src_ip=src_ip[:64],
                    action=action,
                    status=status,
                    raw_ref=f"{filename}:L{idx}",
                    meta={
                        "event_id": eid,
                        "process_name": proc[:256],
                        "command_line": cmdline[:512],
                    },
                )
            )
        else:
            host = _pick(row_lower, ("host", "hostname", "server"))
            user = _pick(row_lower, ("user", "username", "account", "email"))
            src_ip = _pick(row_lower, ("src_ip", "ip", "source_ip", "client_ip", "remote_addr"))
            action = _pick(row_lower, ("action", "event", "event_type", "method")) or "csv_event"
            status = _pick(row_lower, ("status", "outcome", "result")) or "info"
            source = _pick(row_lower, ("source", "log_source")) or "generic_csv"
            events.append(
                NormalizedEvent(
                    timestamp=ts,
                    source=source[:64],
                    host=host[:128],
                    user=user[:128],
                    src_ip=src_ip[:64],
                    action=action[:128],
                    status=status.lower()[:32],
                    raw_ref=f"{filename}:L{idx}",
                    meta={
                        k: v[:256]
                        for k, v in row_lower.items()
                        if k not in {"timestamp", "time", "host", "user", "src_ip", "action", "status"}
                        and v
                    },
                )
            )

    fmt = "windows_evtx_csv" if is_windows else "generic_csv"
    return ParseResult(
        events=events,
        parsed_count=len(events),
        skipped_count=skipped,
        detected_format=fmt,
    )


def _normalize_json_record(rec: dict[str, object], filename: str, idx: int) -> NormalizedEvent | None:
    lower = {str(k).lower(): v for k, v in rec.items()}
    ts_val = None
    for key in ("timestamp", "time", "ts", "@timestamp", "created_at", "date"):
        if key in lower and lower[key] is not None:
            ts_val = str(lower[key])
            break
    ts = parse_flexible_timestamp(ts_val)
    if ts is None:
        return None

    def _str_pick(keys: tuple[str, ...], default: str = "") -> str:
        for k in keys:
            if k in lower and lower[k] is not None:
                val = str(lower[k]).strip()
                if val:
                    return val
        return default

    source = _str_pick(("source", "log_source"), "generic_json")
    host = _str_pick(("host", "hostname", "computer", "server"))
    user = _str_pick(("user", "username", "account", "actor"))
    src_ip = _str_pick(("src_ip", "ip", "client_ip", "source_ip", "remote_addr"))
    action = _str_pick(("action", "event", "event_type", "activity"), "json_event")
    status = _str_pick(("status", "outcome", "result"), "info").lower()
    path = _str_pick(("path", "url", "uri"))
    meta: dict[str, object] = {}
    if path:
        meta["path"] = path[:512]
    for extra_key in ("http_status", "method", "user_agent", "event_id", "command_line"):
        if extra_key in lower and lower[extra_key] is not None:
            meta[extra_key] = lower[extra_key]

    return NormalizedEvent(
        timestamp=ts,
        source=source[:64],
        host=host[:128],
        user=user[:128],
        src_ip=src_ip[:64],
        action=action[:128],
        status=status[:32],
        raw_ref=f"{filename}:#{idx}",
        meta=meta,
    )


def _parse_json_content(text: str, filename: str) -> ParseResult:
    stripped = text.strip()
    events: list[NormalizedEvent] = []
    skipped = 0
    max_lines = get_settings().MAX_PARSE_LINES

    if stripped.startswith("["):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, list):
                for idx, item in enumerate(loaded[:max_lines], start=1):
                    if not isinstance(item, dict):
                        skipped += 1
                        continue
                    ev = _normalize_json_record(item, filename, idx)
                    if ev is None:
                        skipped += 1
                    else:
                        events.append(ev)
                return ParseResult(
                    events=events,
                    parsed_count=len(events),
                    skipped_count=skipped,
                    detected_format="generic_json",
                )
        except json.JSONDecodeError:
            pass
    elif stripped.startswith("{"):
        try:
            loaded = json.loads(stripped)
            if isinstance(loaded, dict):
                records = loaded.get("events") or loaded.get("records") or loaded.get("logs")
                if isinstance(records, list):
                    for idx, item in enumerate(records[:max_lines], start=1):
                        if isinstance(item, dict):
                            ev = _normalize_json_record(item, filename, idx)
                            if ev:
                                events.append(ev)
                            else:
                                skipped += 1
                        else:
                            skipped += 1
                else:
                    ev = _normalize_json_record(loaded, filename, 1)
                    if ev:
                        events.append(ev)
                    else:
                        skipped += 1
                return ParseResult(
                    events=events,
                    parsed_count=len(events),
                    skipped_count=skipped,
                    detected_format="generic_json",
                )
        except json.JSONDecodeError:
            pass

    # Fallback: NDJSON (one JSON object per line)
    for idx, line in enumerate(stripped.splitlines()[:max_lines], start=1):
        s = line.strip()
        if not s:
            continue
        try:
            obj = json.loads(s)
        except json.JSONDecodeError:
            skipped += 1
            continue
        if not isinstance(obj, dict):
            skipped += 1
            continue
        ev = _normalize_json_record(obj, filename, idx)
        if ev:
            events.append(ev)
        else:
            skipped += 1

    return ParseResult(
        events=events,
        parsed_count=len(events),
        skipped_count=skipped,
        detected_format="generic_json",
    )


def _domain_of(addr: str) -> str:
    _, email_addr = parseaddr(addr)
    if "@" in email_addr:
        return email_addr.split("@", 1)[1].lower().strip("> ")
    return ""


def _parse_eml_content(raw_bytes: bytes, filename: str) -> ParseResult:
    try:
        msg = email.parser.BytesParser(policy=email.policy.default).parsebytes(raw_bytes)
    except Exception:
        return ParseResult(
            events=[], parsed_count=0, skipped_count=1, detected_format="email_eml"
        )

    date_hdr = str(msg.get("Date") or "")
    ts = parse_flexible_timestamp(date_hdr) or datetime.now(UTC)

    from_hdr = str(msg.get("From") or "")
    reply_to_hdr = str(msg.get("Reply-To") or "")
    return_path_hdr = str(msg.get("Return-Path") or "")
    to_hdr = str(msg.get("To") or "")
    subject = str(msg.get("Subject") or "")

    from_domain = _domain_of(from_hdr)
    reply_to_domain = _domain_of(reply_to_hdr)
    return_path_domain = _domain_of(return_path_hdr)

    received_headers = [str(v) for v in msg.get_all("Received", [])]
    hop_ips: list[str] = []
    for rec in received_headers:
        hop_ips.extend(_IPV4_EXTRACT_RE.findall(rec))
    src_ip = hop_ips[-1] if hop_ips else ""

    auth_results = " ".join(str(v) for v in msg.get_all("Authentication-Results", []))
    received_spf = " ".join(str(v) for v in msg.get_all("Received-SPF", []))
    combined_auth = f"{auth_results} {received_spf}"

    spf_match = _SPF_RE.search(combined_auth)
    dkim_match = _DKIM_RE.search(combined_auth)
    dmarc_match = _DMARC_RE.search(combined_auth)

    spf_result = spf_match.group(1).lower() if spf_match else "unknown"
    dkim_result = dkim_match.group(1).lower() if dkim_match else "unknown"
    dmarc_result = dmarc_match.group(1).lower() if dmarc_match else "unknown"

    urls: list[str] = []
    attachments: list[dict[str, object]] = []

    if msg.is_multipart():
        for part in msg.walk():
            disp = str(part.get_content_disposition() or "").lower()
            ctype = part.get_content_type()
            fname = part.get_filename()
            if disp == "attachment" or fname:
                payload = part.get_payload(decode=True) or b""
                attachments.append(
                    {
                        "filename": fname or "unnamed_attachment",
                        "content_type": ctype,
                        "size_bytes": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                    }
                )
            elif ctype in ("text/plain", "text/html"):
                try:
                    body_text = part.get_content()
                except Exception:
                    raw_part = part.get_payload(decode=True) or b""
                    body_text = raw_part.decode("utf-8", errors="replace")
                if isinstance(body_text, str):
                    urls.extend(_URL_EXTRACT_RE.findall(body_text))
    else:
        try:
            body_text = msg.get_content()
        except Exception:
            raw_part = msg.get_payload(decode=True) or b""
            body_text = raw_part.decode("utf-8", errors="replace")
        if isinstance(body_text, str):
            urls.extend(_URL_EXTRACT_RE.findall(body_text))

    unique_urls = list(dict.fromkeys(urls))[:50]
    _, recipient_email = parseaddr(to_hdr)
    _, sender_email = parseaddr(from_hdr)

    ev = NormalizedEvent(
        timestamp=ts,
        source="email_eml",
        host=from_domain[:128],
        user=(recipient_email or sender_email)[:128],
        src_ip=src_ip[:64],
        action="email_received",
        status="info",
        raw_ref=f"{filename}:headers",
        meta={
            "from": from_hdr[:200],
            "sender_email": sender_email[:200],
            "reply_to": reply_to_hdr[:200],
            "return_path": return_path_hdr[:200],
            "from_domain": from_domain,
            "reply_to_domain": reply_to_domain,
            "return_path_domain": return_path_domain,
            "reply_to_mismatch": bool(reply_to_domain and from_domain and reply_to_domain != from_domain),
            "return_path_mismatch": bool(
                return_path_domain and from_domain and return_path_domain != from_domain
            ),
            "subject": subject[:250],
            "spf": spf_result,
            "dkim": dkim_result,
            "dmarc": dmarc_result,
            "received_hops": len(received_headers),
            "hop_ips": hop_ips[:15],
            "urls": unique_urls,
            "attachments": attachments,
        },
    )

    return ParseResult(
        events=[ev],
        parsed_count=1,
        skipped_count=0,
        detected_format="email_eml",
    )


def parse_evidence_bytes(filename: str, raw_bytes: bytes) -> ParseResult:
    """Auto-detect log format from extension and content, then normalize events."""
    ext = Path(filename).suffix.lower()
    if ext == ".eml":
        return _parse_eml_content(raw_bytes, filename)

    text = raw_bytes.decode("utf-8", errors="replace")
    if ext == ".json":
        return _parse_json_content(text, filename)
    if ext == ".csv":
        return _parse_csv_content(text, filename)

    # .log or .txt: sniff first non-empty lines to distinguish web access vs linux auth
    lines = text.splitlines()
    sample = [ln.strip() for ln in lines[:25] if ln.strip()]
    if not sample:
        return ParseResult(events=[], parsed_count=0, skipped_count=0, detected_format="empty")

    web_hits = sum(1 for ln in sample if _WEB_LOG_RE.match(ln))
    if web_hits >= max(1, len(sample) // 3):
        return _parse_web_access_lines(lines, filename)

    return _parse_linux_auth_lines(lines, filename)
