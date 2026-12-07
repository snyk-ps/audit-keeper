"""Tests for the output path scheme."""

from datetime import datetime, timezone

from integrations.paths import capture_date, issues_path


def test_product_path() -> None:
    """Snyk Code is filed under code/group."""
    captured = datetime(2026, 11, 6, 14, tzinfo=timezone.utc)
    path = issues_path("Snyk Code", "20261106T140000Z-a1b2c3", captured)
    assert path == "code/group/2026/11/06/20261106T140000Z-a1b2c3/issues.csv"


def test_capture_date_uses_utc() -> None:
    """A late evening in a negative offset is the next UTC date."""
    captured = datetime.fromisoformat("2026-11-06T23:30:00-05:00")
    assert capture_date(captured) == "2026/11/07"


def test_part_numbering() -> None:
    """Multi-file exports use a numbered part name."""
    captured = datetime(2026, 11, 6, tzinfo=timezone.utc)
    path = issues_path("Snyk Open Source", "run", captured, part=2)
    assert path.endswith("issues.part-002.csv")
    assert path.startswith("open-source/group/")
