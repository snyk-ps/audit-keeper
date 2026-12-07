"""Tests for the collector deadline."""

import pytest

from snyk.deadline import Deadline
from snyk.errors import DeadlineExceeded


def test_deadline_fires_when_the_clock_passes_it() -> None:
    """The deadline uses the injected clock."""
    clock = {"now": 0.0}
    deadline = Deadline(10, clock=lambda: clock["now"])
    deadline.check()
    clock["now"] = 10
    with pytest.raises(DeadlineExceeded, match="10"):
        deadline.check()
