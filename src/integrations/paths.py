"""Output path scheme.

All capture dates are UTC. ``run_id`` is part of every path so a rerun writes
a new directory.
"""

from __future__ import annotations

from datetime import datetime, timezone

PRODUCT_DIRS = {
    "Snyk Code": "code",
    "Snyk Open Source": "open-source",
}


def product_dir(product: str) -> str:
    """Return the path segment for a Snyk product name.

    Args:
        product: Product name, for example ``Snyk Code``.

    Returns:
        ``code`` or ``open-source``.

    Raises:
        ValueError: The product is not one this exporter writes.
    """
    try:
        return PRODUCT_DIRS[product]
    except KeyError as exc:
        raise ValueError(f"unknown product: {product}") from exc


def capture_date(moment: datetime) -> str:
    """Return the ``YYYY/MM/DD`` segment for a moment, in UTC.

    Args:
        moment: Capture time. Naive values are treated as UTC.

    Returns:
        The date path segment.
    """
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y/%m/%d")


def issues_path(
    product: str,
    run_id: str,
    captured: datetime,
    *,
    org_slug: str | None = None,
    part: int | None = None,
) -> str:
    """Return the path of an issues CSV.

    Args:
        product: Snyk product name.
        run_id: Run identifier.
        captured: Capture time.
        org_slug: Set for a derived per-Org file. Otherwise the file is the
            Group original.
        part: 1-based part number when the API returned several files.

    Returns:
        A relative path.
    """
    folder = "group" if org_slug is None else org_slug
    name = "issues.csv" if part is None else f"issues.part-{part:03d}.csv"
    return f"{product_dir(product)}/{folder}/{capture_date(captured)}/{run_id}/{name}"


def audit_log_path(scope: str, run_id: str, captured: datetime, suffix: str) -> str:
    """Return the path of an audit-log file.

    Args:
        scope: ``group`` or ``org-<id>``.
        run_id: Run identifier.
        captured: Capture time.
        suffix: ``json`` or ``csv``.

    Returns:
        A relative path.
    """
    return f"audit-logs/{scope}/{capture_date(captured)}/{run_id}/audit_log.{suffix}"


def inventory_path(name: str, run_id: str, captured: datetime) -> str:
    """Return the path of an inventory CSV.

    Args:
        name: ``orgs``, ``projects`` or ``targets``.
        run_id: Run identifier.
        captured: Capture time.

    Returns:
        A relative path.
    """
    return f"inventory/{capture_date(captured)}/{run_id}/{name}.csv"


def ignores_path(product: str, run_id: str, captured: datetime, kind: str) -> str:
    """Return the path of an ignores evidence or normalised CSV file.

    Args:
        product: Snyk product name.
        run_id: Run identifier.
        captured: Capture time.
        kind: ``raw`` (``ignores.raw.json``) or ``csv`` (``ignores.csv``).

    Returns:
        A relative path.
    """
    filename = "ignores.raw.json" if kind == "raw" else "ignores.csv"
    return f"{product_dir(product)}/group/{capture_date(captured)}/{run_id}/{filename}"


def manifest_path(run_id: str, captured: datetime) -> str:
    """Return the path of the run manifest.

    Args:
        run_id: Run identifier.
        captured: Capture time.

    Returns:
        A relative path.
    """
    return f"manifests/{capture_date(captured)}/{run_id}/manifest.json"
