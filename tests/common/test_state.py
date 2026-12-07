"""Tests for the local state store."""

from datetime import datetime, timedelta, timezone

import pytest

from common.state import StateError, StateStore


def test_missing_state_is_empty(tmp_path) -> None:
    """A new directory has no watermark and no posts."""
    store = StateStore(tmp_path)
    assert store.watermark("group") is None
    now = datetime(2026, 11, 6, tzinfo=timezone.utc)
    assert store.export_posts_since(now, timedelta(hours=1)) == []


def test_watermark_round_trip(tmp_path) -> None:
    """A watermark is readable after it is written."""
    store = StateStore(tmp_path)
    store.set_watermark("group", "2026-11-06T14:00:00Z")
    assert store.watermark("group") == "2026-11-06T14:00:00Z"


def test_posts_inside_the_window_are_kept(tmp_path) -> None:
    """Posts older than an hour drop out of the rolling window."""
    store = StateStore(tmp_path)
    now = datetime(2026, 11, 6, 14, 0, tzinfo=timezone.utc)
    store.record_export_post(now - timedelta(hours=2))
    store.record_export_post(now - timedelta(minutes=5))
    posts = store.export_posts_since(now, timedelta(hours=1))
    assert len(posts) == 1


def test_corrupt_state_raises(tmp_path) -> None:
    """A state file that is not JSON is an error."""
    (tmp_path / "watermarks.json").write_text("{", encoding="utf-8")
    with pytest.raises(StateError):
        StateStore(tmp_path).watermark("group")
