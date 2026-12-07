"""Collector time limit checked between requests."""

from __future__ import annotations

import time
from collections.abc import Callable

from snyk.errors import DeadlineExceeded


class Deadline:
    """A time limit measured by an injectable clock.

    Args:
        seconds: Limit in seconds.
        clock: Returns the current time in the same units. Defaults to
            ``time.monotonic``.
    """

    def __init__(self, seconds: float, clock: Callable[[], float] | None = None) -> None:
        self.seconds = seconds
        self.clock = clock or time.monotonic
        self.end = self.clock() + seconds

    def check(self) -> None:
        """Raise if the limit has been reached.

        Raises:
            DeadlineExceeded: The clock is at or past the limit.
        """
        if self.clock() >= self.end:
            raise DeadlineExceeded(f"collector exceeded its time limit of {self.seconds:g}s")

    def expired(self) -> bool:
        """Return whether the limit has been reached.

        Returns:
            True when :meth:`check` would raise.
        """
        return self.clock() >= self.end
