"""PII masking utilities for privacy-preserving triage views and PDF exports."""

from __future__ import annotations

import ipaddress
import re

_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-])([A-Za-z0-9._%+-]*)(@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")
_IPV4_RE = re.compile(r"\b(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")


def mask_ip(ip_str: str) -> str:
    """Mask an IPv4 or IPv6 address while preserving network prefix context."""
    raw = (ip_str or "").strip()
    if not raw:
        return ""
    try:
        addr = ipaddress.ip_address(raw)
        if isinstance(addr, ipaddress.IPv4Address):
            parts = raw.split(".")
            return f"{parts[0]}.{parts[1]}.x.x"
        hextets = addr.exploded.split(":")
        return f"{hextets[0]}:{hextets[1]}:xxxx:xxxx::"
    except ValueError:
        return raw


def mask_email(email_str: str) -> str:
    """Mask an email address as a***@domain.com."""
    raw = (email_str or "").strip()
    if not raw or "@" not in raw:
        return raw
    local, domain = raw.split("@", 1)
    if not local:
        return f"***@{domain}"
    return f"{local[0]}***@{domain}"


def mask_username(user_str: str) -> str:
    """Mask a username or email identifier cleanly."""
    raw = (user_str or "").strip()
    if not raw:
        return ""
    if "@" in raw:
        return mask_email(raw)
    if raw.lower() in {"root", "admin", "administrator", "system", "www-data", "nobody"}:
        return raw
    if len(raw) <= 2:
        return f"{raw[0]}*"
    return f"{raw[0]}***{raw[-1]}"


def mask_text_pii(text: str) -> str:
    """Redact IPv4 addresses and email addresses inside free-text descriptions."""
    if not text:
        return ""
    masked = _EMAIL_RE.sub(lambda m: f"{m.group(1)}***{m.group(3)}", text)
    masked = _IPV4_RE.sub(lambda m: f"{m.group(1)}.{m.group(2)}.x.x", masked)
    return masked
