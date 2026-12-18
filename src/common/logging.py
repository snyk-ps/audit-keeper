"""JSON logging with secret redaction."""

from __future__ import annotations

import json
import logging
from typing import TextIO

_MIN_SECRET_LENGTH = 8
_secrets: list[str] = []


def set_redacted_secrets(values: list[str]) -> None:
    """Replace the values that log output must not contain.

    Args:
        values: Secret strings. Empty and very short values are ignored so
            they cannot blank out ordinary log text.
    """
    global _secrets
    _secrets = [value for value in values if len(value) >= _MIN_SECRET_LENGTH]


def current_secrets() -> list[str]:
    """Return the secrets currently being redacted."""
    return list(_secrets)


def redact(text: str, secrets: list[str] | None = None) -> str:
    """Replace secret values in ``text`` with ``[REDACTED]``.

    Args:
        text: Log text that may contain secrets.
        secrets: Values to remove. Defaults to the process redaction list.

    Returns:
        The text with each secret replaced. Longer secrets are removed first.
    """
    hidden = current_secrets() if secrets is None else secrets
    redacted = text
    for secret in sorted(hidden, key=len, reverse=True):
        if len(secret) >= _MIN_SECRET_LENGTH:
            redacted = redacted.replace(secret, "[REDACTED]")
    return redacted


class JsonRedactingFormatter(logging.Formatter):
    """Format log records as one JSON object, then redact secrets."""

    def format(self, record: logging.LogRecord) -> str:
        """Format one record.

        Args:
            record: The log record to format.

        Returns:
            A single-line JSON object with secrets removed.
        """
        message = record.getMessage()
        if record.exc_info:
            message = f"{message}\n{self.formatException(record.exc_info)}"
        if not message.startswith("{"):
            message = json.dumps({"level": record.levelname, "message": message})
        return redact(message)


def configure_logging(level: str, stream: TextIO | None = None) -> logging.Logger:
    """Attach one redacting JSON handler to the application logger.

    Args:
        level: Logging level name, for example ``INFO``.
        stream: Stream to write to. Defaults to stderr when omitted by the
            handler.

    Returns:
        The ``audit_keeper`` logger.
    """
    logger = logging.getLogger("audit_keeper")
    logger.handlers.clear()
    logger.setLevel(level.upper())
    handler = logging.StreamHandler(stream)
    handler.setFormatter(JsonRedactingFormatter())
    logger.addHandler(handler)
    logger.propagate = False
    logging.getLogger("azure").setLevel(logging.WARNING)
    return logger
