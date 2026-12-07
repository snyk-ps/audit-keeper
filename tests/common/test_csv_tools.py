"""Tests for CSV counting and the Org split."""

import csv
import io

from common.csv_tools import count_data_rows, parsed_rows, safe_slug, split_csv_by_column


def _csv(rows: list[list[str]]) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8")


def test_multiline_field_counts_as_one_row() -> None:
    """A quoted field with a newline is one data row."""
    payload = _csv([["ORG_PUBLIC_ID", "TITLE"], ["o1", "line one\nline two"]])
    assert count_data_rows(payload) == 1


def test_split_preserves_multiline_fields_and_row_count() -> None:
    """Derived files keep field values and together match the original."""
    payload = _csv(
        [
            ["ORG_PUBLIC_ID", "TITLE"],
            ["o1", "line one\nline two, still"],
            ["o2", "plain"],
            ["o1", "second"],
        ]
    )
    grouped = split_csv_by_column(payload, "ORG_PUBLIC_ID")
    derived = sum(count_data_rows(item) for item in grouped.values())
    assert derived == count_data_rows(payload)
    values = {tuple(row) for row in parsed_rows(grouped["o1"])[1:]}
    assert ("o1", "line one\nline two, still") in values


def test_unsafe_slug_is_path_safe() -> None:
    """Slugs with traversal characters become a safe folder name."""
    slug = safe_slug("../secret", "33333333-3333-4333-8333-333333333333")
    assert "/" not in slug and ".." not in slug
    assert slug


def test_empty_slug_uses_the_org_id() -> None:
    """A slug with no safe characters falls back to the Org id."""
    assert safe_slug("../", "abc") == "org-abc"
