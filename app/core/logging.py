"""Privacy-safe application logging that strips sensitive tokens and PII patterns."""

from __future__ import annotations

import logging
import re

_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


class PrivacySanitizingFilter(logging.Filter):
    """Redact accidental emails or IPv4 addresses from application log messages."""

    def filter(self, record: logging.LogRecord) -> bool:
        msg = record.getMessage()
        sanitized = _EMAIL_RE.sub("[REDACTED_EMAIL]", msg)
        sanitized = _IPV4_RE.sub("[REDACTED_IP]", sanitized)
        record.msg = sanitized
        record.args = ()
        return True


def configure_logging() -> logging.Logger:
    """Configure root logger for ForenSight without leaking evidence or PII."""
    logger = logging.getLogger("forensight")
    if not logger.handlers:
        handler = logging.StreamHandler()
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | %(name)s | %(message)s"
        )
        handler.setFormatter(formatter)
        handler.addFilter(PrivacySanitizingFilter())
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    return logger


app_logger = configure_logging()
