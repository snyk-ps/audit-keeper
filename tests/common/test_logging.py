"""Tests for JSON logging and secret redaction."""

import io
import logging

from common.logging import configure_logging, redact, set_redacted_secrets

TOKEN = "snyk-test-token-do-not-log"


def test_redact_replaces_the_token() -> None:
    """The token and an Authorization header value are removed."""
    text = redact(f"Authorization: token {TOKEN}", [TOKEN])
    assert TOKEN not in text
    assert "[REDACTED]" in text


def test_token_cannot_appear_in_log_output() -> None:
    """Log records and exception text lose the token."""
    stream = io.StringIO()
    configure_logging("DEBUG", stream)
    set_redacted_secrets([TOKEN])
    logging.getLogger("audit_keeper.http").info(f"Authorization: token {TOKEN}")
    try:
        raise RuntimeError(f"failed with {TOKEN}")
    except RuntimeError:
        logging.getLogger("audit_keeper").exception("request failed")
    output = stream.getvalue()
    assert TOKEN not in output
    assert "[REDACTED]" in output
