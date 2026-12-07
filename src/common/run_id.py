"""Time-sortable run identifiers."""

from __future__ import annotations

import secrets
from datetime import datetime, timezone


def new_run_id(now: datetime | None = None) -> str:
    """Return a UTC run id that sorts chronologically as text.

    Args:
        now: Moment to encode. Defaults to the current UTC time.

    Returns:
        An id of the form ``YYYYMMDDTHHMMSSZ`` plus a short random suffix.
    """
    moment = now or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    stamp = moment.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    return f"{stamp}-{secrets.token_hex(3)}"
