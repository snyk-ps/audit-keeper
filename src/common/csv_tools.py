"""CSV counting and the derived Org split.

The original export file is never rewritten. Derived files keep the same
header, column order and field values. Quoting may differ; byte identity is
required only of the original.
"""

from __future__ import annotations

import csv
import io
import re

_SAFE_SLUG = re.compile(r"[^A-Za-z0-9_-]+")


def count_data_rows(payload: bytes) -> int:
    """Count data rows, treating a quoted multi-line field as one row.

    Args:
        payload: CSV bytes, including the header.

    Returns:
        The number of rows after the header. An empty file counts as zero.
    """
    rows = _read_rows(payload)
    if not rows:
        return 0
    return len(rows) - 1


def safe_slug(slug: str, org_id: str) -> str:
    """Return a path-safe folder name for an Org slug.

    Args:
        slug: Org slug from the export.
        org_id: Org id used when the slug has no safe characters.

    Returns:
        A name containing only letters, digits, ``-`` and ``_``.
    """
    cleaned = _SAFE_SLUG.sub("-", slug).strip("-")
    if not cleaned:
        return "org-" + _SAFE_SLUG.sub("-", org_id).strip("-")
    return cleaned


def split_csv_by_column(payload: bytes, column: str) -> dict[str, bytes]:
    """Route each data row into a CSV keyed by one column.

    Args:
        payload: Original CSV bytes.
        column: Header name to group by.

    Returns:
        Mapping of the column value to CSV bytes with the original header.

    Raises:
        ValueError: The column is not in the header.
    """
    rows = _read_rows(payload)
    if not rows:
        return {}
    header = rows[0]
    if column not in header:
        raise ValueError(f"column {column} is not in the header")
    index = header.index(column)
    groups: dict[str, list[list[str]]] = {}
    for row in rows[1:]:
        key = row[index] if index < len(row) else ""
        groups.setdefault(key, []).append(row)
    outputs: dict[str, bytes] = {}
    for key, grouped in groups.items():
        buffer = io.StringIO(newline="")
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(header)
        writer.writerows(grouped)
        outputs[key] = buffer.getvalue().encode("utf-8")
    return outputs


def parsed_rows(payload: bytes) -> list[list[str]]:
    """Return every row, including the header, with multi-line fields joined.

    Args:
        payload: CSV bytes.

    Returns:
        Rows as parsed by the standard CSV reader.
    """
    return _read_rows(payload)


def _read_rows(payload: bytes) -> list[list[str]]:
    text = payload.decode("utf-8-sig")
    return list(csv.reader(io.StringIO(text, newline="")))
