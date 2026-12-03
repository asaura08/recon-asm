from __future__ import annotations

import logging
import re

SECRET_PATTERN = re.compile(
    r"(?i)(authorization|cookie|set-cookie|api[_-]?key|token|secret|password)(\s*[:=]\s*)([^\s,;]+)"
)


class RedactingFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        return SECRET_PATTERN.sub(r"\1\2[REDACTED]", super().format(record))


def configure_logging(level: str = "INFO") -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(RedactingFormatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(level)
