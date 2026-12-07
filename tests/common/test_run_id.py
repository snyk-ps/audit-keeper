"""Tests for run ids."""

from datetime import datetime, timedelta, timezone

from common.run_id import new_run_id


def test_run_id_format() -> None:
    """A run id is a UTC timestamp plus a short suffix."""
    moment = datetime(2026, 11, 6, 14, 0, tzinfo=timezone.utc)
    run_id = new_run_id(moment)
    stamp, suffix = run_id.split("-")
    assert stamp == "20261106T140000Z"
    assert len(suffix) == 6


def test_run_ids_sort_by_time() -> None:
    """Ids generated a second apart sort in time order as text."""
    start = datetime(2026, 11, 6, 14, 0, tzinfo=timezone.utc)
    earlier = new_run_id(start)
    later = new_run_id(start + timedelta(seconds=1))
    assert earlier < later
