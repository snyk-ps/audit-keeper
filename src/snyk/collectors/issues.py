"""Issues collector: one Group export per product, stored unmodified."""

from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta, timezone

from common.csv_tools import count_data_rows, parsed_rows, safe_slug, split_csv_by_column
from common.manifest import FileEntry
from common.streams import ChunkReader
from config.settings import Settings
from integrations.paths import issues_path
from integrations.sink import RunWriter
from snyk.client import SnykClient
from snyk.deadline import Deadline
from snyk.errors import BudgetExceeded, ExportJobFailed, ExportPollTimeout
from snyk.export_api import (
    build_filters,
    download,
    export_result,
    export_status,
    result_urls,
    start_export,
)
from snyk.collectors.results import CollectorOutcome

_ERROR_STATUSES = {"ERRORED", "ERROR"}


def collect_issues(
    *,
    client: SnykClient,
    settings: Settings,
    writer: RunWriter,
    read_stored: Callable[[str], bytes],
    reserve_post: Callable[[datetime], None],
    run_id: str,
    started_at: datetime,
    split_by_org: bool,
    sleeper: Callable[[float], None],
    clock: Callable[[], float],
) -> CollectorOutcome:
    """Export each configured product and optionally split the copy by Org.

    A failure of one product does not stop the others. The original file is
    the evidence of record and is kept even when the row count does not match.

    Args:
        client: Snyk client.
        settings: Resolved settings.
        writer: Run writer.
        read_stored: Reads a path back after it has been stored.
        reserve_post: Records an export POST or raises :class:`BudgetExceeded`.
        run_id: Run identifier.
        started_at: Capture time.
        split_by_org: Write derived per-Org files after each original.
        sleeper: Wait used between status polls.
        clock: Clock used for the collector deadline and the poll timeout.

    Returns:
        The collector outcome.
    """
    files: list[FileEntry] = []
    errors: list[str] = []
    slug_map: dict[str, dict[str, str]] = {}
    conservation: list[dict[str, object]] = []
    deadline = Deadline(settings.collector_timeout_seconds, clock)
    for product in settings.snyk_products:
        try:
            deadline.check()
            product_files, product_map, product_check = _export_product(
                client=client,
                settings=settings,
                writer=writer,
                read_stored=read_stored,
                reserve_post=reserve_post,
                run_id=run_id,
                started_at=started_at,
                product=product,
                split_by_org=split_by_org,
                sleeper=sleeper,
                clock=clock,
                deadline=deadline,
            )
            files.extend(product_files)
            slug_map.update(product_map)
            if product_check is not None:
                conservation.append(product_check)
            if any(item.row_count_match is False for item in product_files):
                errors.append(f"{product}: row count does not match the export")
        except Exception as exc:
            errors.append(f"{product}: {exc}")
    extras: dict[str, object] = {}
    if slug_map:
        extras["org_slug_map"] = slug_map
    if conservation:
        extras["split_conservation"] = conservation
    return CollectorOutcome(
        name="issues",
        status="failed" if errors else "succeeded",
        error="; ".join(errors) or None,
        window={"from": _introduced(settings.snyk_introduced_from), "to": _stamp(started_at)},
        files=files,
        extras=extras,
    )


def _export_product(
    *,
    client: SnykClient,
    settings: Settings,
    writer: RunWriter,
    read_stored: Callable[[str], bytes],
    reserve_post: Callable[[datetime], None],
    run_id: str,
    started_at: datetime,
    product: str,
    split_by_org: bool,
    sleeper: Callable[[float], None],
    clock: Callable[[], float],
    deadline: Deadline,
) -> tuple[list[FileEntry], dict[str, dict[str, str]], dict[str, object] | None]:
    filters = build_filters(
        product=product,
        introduced_from=settings.snyk_introduced_from,
        origins=settings.snyk_project_origins,
        statuses=settings.snyk_issue_statuses,
        org_ids=settings.snyk_org_ids,
    )
    export_id, retried = _start_and_poll(
        client, settings, reserve_post, filters, sleeper, clock, deadline, started_at
    )
    attributes = export_result(client, settings.snyk_group_id, export_id)
    urls = result_urls(attributes)
    api_rows = int(attributes.get("row_count") or 0)
    stored: list[tuple[str, bytes]] = []
    for index, url in enumerate(urls, start=1):
        part = index if len(urls) > 1 else None
        path = issues_path(product, run_id, started_at, part=part)
        writer.write(path, ChunkReader(download(client, url)), {"run_id": run_id})
        stored.append((path, read_stored(path)))
    parsed_total = sum(count_data_rows(payload) for _, payload in stored)
    matched = parsed_total == api_rows
    files = [
        FileEntry(
            path=path,
            sha256=_sha(payload),
            bytes=len(payload),
            rows=count_data_rows(payload),
            derived=False,
            collector="issues",
            row_count=api_rows,
            row_count_match=matched,
        )
        for path, payload in stored
    ]
    slug_map: dict[str, dict[str, str]] = {}
    check = None
    if split_by_org and stored:
        derived, slug_map, check = _split(product, run_id, started_at, stored, writer)
        files.extend(derived)
    if retried:
        check = check or {}
        check["retried"] = True
    return files, slug_map, check


def _start_and_poll(
    client: SnykClient,
    settings: Settings,
    reserve_post: Callable[[datetime], None],
    filters: dict[str, object],
    sleeper: Callable[[float], None],
    clock: Callable[[], float],
    deadline: Deadline,
    started_at: datetime,
) -> tuple[str, bool]:
    """Start an export and poll it, retrying once after an error status."""
    try:
        return _once(client, settings, reserve_post, filters, sleeper, clock, deadline, started_at), False
    except ExportJobFailed:
        export_id = _once(
            client, settings, reserve_post, filters, sleeper, clock, deadline, started_at
        )
        return export_id, True


def _once(
    client: SnykClient,
    settings: Settings,
    reserve_post: Callable[[datetime], None],
    filters: dict[str, object],
    sleeper: Callable[[float], None],
    clock: Callable[[], float],
    deadline: Deadline,
    started_at: datetime,
) -> str:
    deadline.check()
    reserve_post(started_at)
    export_id = start_export(client, settings.snyk_group_id, filters)  # type: ignore[arg-type]
    _poll(client, settings, export_id, sleeper, clock, deadline)
    return export_id


def _poll(
    client: SnykClient,
    settings: Settings,
    export_id: str,
    sleeper: Callable[[float], None],
    clock: Callable[[], float],
    deadline: Deadline,
) -> None:
    poll_deadline = Deadline(settings.export_poll_timeout_seconds, clock)
    while True:
        deadline.check()
        poll_deadline.check()
        status = export_status(client, settings.snyk_group_id, export_id)
        if status == "FINISHED":
            return
        if status in _ERROR_STATUSES:
            raise ExportJobFailed(f"export job {status}")
        sleeper(settings.export_poll_interval_seconds)
        if poll_deadline.expired():
            raise ExportPollTimeout(
                f"export job did not finish within {settings.export_poll_timeout_seconds:g}s"
            )


def _split(
    product: str,
    run_id: str,
    started_at: datetime,
    stored: list[tuple[str, bytes]],
    writer: RunWriter,
) -> tuple[list[FileEntry], dict[str, dict[str, str]], dict[str, object]]:
    original_rows = 0
    derived_rows = 0
    files: list[FileEntry] = []
    slug_map: dict[str, dict[str, str]] = {}
    used: dict[str, str] = {}
    for _, payload in stored:
        rows = parsed_rows(payload)
        original_rows += max(0, len(rows) - 1)
        header = rows[0] if rows else []
        grouped = split_csv_by_column(payload, "ORG_PUBLIC_ID")
        slug_index = header.index("ORG_SLUG") if "ORG_SLUG" in header else None
        name_index = header.index("ORG_DISPLAY_NAME") if "ORG_DISPLAY_NAME" in header else None
        for org_id, org_payload in grouped.items():
            org_rows = parsed_rows(org_payload)
            sample = org_rows[1] if len(org_rows) > 1 else []
            slug = sample[slug_index] if slug_index is not None and slug_index < len(sample) else org_id
            display = sample[name_index] if name_index is not None and name_index < len(sample) else ""
            folder = safe_slug(slug, org_id)
            if folder in used and used[folder] != org_id:
                folder = safe_slug(f"{folder}-{org_id}", org_id)
            used[folder] = org_id
            path = issues_path(product, run_id, started_at, org_slug=folder)
            result = writer.write(path, org_payload, {})
            count = count_data_rows(org_payload)
            derived_rows += count
            files.append(
                FileEntry(
                    path=result.path,
                    sha256=result.sha256,
                    bytes=result.byte_count,
                    rows=count,
                    derived=True,
                    collector="issues",
                )
            )
            slug_map[folder] = {"org_id": org_id, "display_name": display}
    return files, slug_map, {
        "product": product,
        "original_rows": original_rows,
        "derived_rows": derived_rows,
        "matched": original_rows == derived_rows,
    }


def reserve_export_post(state: object, settings: Settings, when: datetime) -> None:
    """Record a POST or refuse it when the rolling hour is full.

    Args:
        state: A :class:`common.state.StateStore`.
        settings: Settings, for the configured ceiling.
        when: When the POST is about to be sent.

    Raises:
        BudgetExceeded: Another POST would exceed the ceiling. The message
            gives the count and the next allowed time.
    """
    posts = state.export_posts_since(when, timedelta(hours=1))  # type: ignore[attr-defined]
    limit = settings.export_post_limit_per_hour
    if len(posts) >= limit:
        earliest = min(posts)
        next_allowed = earliest + timedelta(hours=1)
        stamp = next_allowed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        raise BudgetExceeded(
            f"export POST budget reached: {len(posts)} in the last hour; next POST allowed at {stamp}"
        )
    state.record_export_post(when)  # type: ignore[attr-defined]


def _sha(payload: bytes) -> str:
    import hashlib

    return hashlib.sha256(payload).hexdigest()


def _introduced(value: str) -> str:
    return value if "T" in value else f"{value}T00:00:00Z"


def _stamp(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
