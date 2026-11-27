"""Logging setup with redaction of secret-like fields."""
import logging
import re

REDACTED = "[REDACTED]"
_SENSITIVE_KEYS = r"(password|passwd|secret|token|api[_-]?key|private[_-]?key|authorization|credential)"
_PATTERN = re.compile(rf"(?i)({_SENSITIVE_KEYS}\"?\s*[:=]\s*)(\"[^\"]*\"|'[^']*'|[^\s,;&]+)")


def redact(text: str) -> str:
    return _PATTERN.sub(lambda m: f"{m.group(1)}{REDACTED}", text)


class RedactionFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact(record.getMessage())
        record.args = None
        return True


def configure_logging() -> None:
    handler = logging.StreamHandler()
    handler.addFilter(RedactionFilter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(logging.INFO)
