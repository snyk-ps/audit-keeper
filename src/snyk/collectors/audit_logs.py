"""Audit-log collector: raw pages plus a flattened CSV, with watermarks."""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import datetime, timedelta, timezone

import httpx

from common.csv_tools import count_data_rows
from common.manifest import FileEntry
from config.settings import Settings
from integrations.paths import audit_log_path
from integrations.sink import RunWriter, WriteResult
from snyk.audit_logs_api import search_group, search_org
from snyk.client import SnykClient
from snyk.collectors.results import CollectorOutcome
from snyk.deadline import Deadline
from snyk.inventory_api import list_orgs

_COLUMNS = ["created", "event", "group_id", "org_id", "project_id", "actor", "content_json"]
_ACTOR_KEYS = ("actor", "user_id", "userId", "user")


def collect_audit_logs(
    *,
    client: SnykClient,
    settings: Settings,
    writer: RunWriter,
    watermark_of: Callable[[str], str | None],
    set_watermark: Callable[[str, str], None],
    run_id: str,
    started_at: datetime,
    clock: Callable[[], float],
) -> CollectorOutcome:
    """Export Group audit logs, and each Org when configured.

    The watermark advances only after that scope's files are stored. An empty
    window still writes a header-only CSV and the empty page.

    Args:
        client: Snyk client.
        settings: Resolved settings.
        writer: Run writer.
        watermark_of: Returns the stored watermark for a scope.
        set_watermark: Persists a scope watermark.
        run_id: Run identifier.
        started_at: Exclusive end of this window.
        clock: Clock for the collector deadline.

    Returns:
        The collector outcome. One failed scope fails the collector after the
        other scopes have run.
    """
    deadline = Deadline(settings.collector_timeout_seconds, clock)
    end = _stamp(started_at)
    scopes = [("group", None)]
    if settings.audit_log_include_orgs:
        org_ids = settings.snyk_org_ids or [str(item["id"]) for item in list_orgs(client, settings.snyk_group_id)]
        scopes.extend((f"org-{org_id}", org_id) for org_id in org_ids)
    files: list[FileEntry] = []
    errors: list[str] = []
    actors: dict[str, bool] = {}
    windows: dict[str, dict[str, str]] = {}
    for scope, org_id in scopes:
        try:
            deadline.check()
            start = watermark_of(scope) or _stamp(started_at - timedelta(days=settings.audit_log_lookback_days))
            pages = (
                search_group(client, settings.snyk_group_id, start, end)
                if org_id is None
                else search_org(client, org_id, start, end)
            )
            written, actor_found, rows = _write_scope(writer, scope, run_id, started_at, pages)
            set_watermark(scope, end)
            files.extend(written)
            actors[scope] = actor_found
            windows[scope] = {"from": start, "to": end}
            del rows
        except Exception as exc:
            errors.append(f"{scope}: {exc}")
    return CollectorOutcome(
        name="audit-logs",
        status="failed" if errors else "succeeded",
        error="; ".join(errors) or None,
        window={"to": end},
        files=files,
        extras={"actor_found": actors, "windows": windows},
    )


def _write_scope(
    writer: RunWriter,
    scope: str,
    run_id: str,
    started_at: datetime,
    pages: list[httpx.Response],
) -> tuple[list[FileEntry], bool, int]:
    raw = b"[" + b",".join(page.content for page in pages) + b"]"
    rows, actor_found = _flatten(pages)
    json_path = audit_log_path(scope, run_id, started_at, "json")
    csv_path = audit_log_path(scope, run_id, started_at, "csv")
    json_result = writer.write(json_path, raw, {"run_id": run_id})
    csv_result = writer.write(csv_path, _csv_bytes(rows), {"run_id": run_id})
    return (
        [_entry(json_result, "audit-logs", None), _entry(csv_result, "audit-logs", count_data_rows(_csv_bytes(rows)))],
        actor_found,
        len(rows),
    )


def _page_items(payload: object) -> list[object]:
    if not isinstance(payload, dict):
        return []
    data = payload.get("data")
    if isinstance(data, dict):
        items = data.get("items")
        return items if isinstance(items, list) else []
    if isinstance(data, list):
        return data
    return []


def _flatten(pages: list[httpx.Response]) -> tuple[list[dict[str, str]], bool]:
    rows: list[dict[str, str]] = []
    actor_found = False
    for page in pages:
        for item in _page_items(page.json()):
            if not isinstance(item, dict):
                continue
            fields = _fields(item)
            actor = _actor(fields)
            actor_found = actor_found or bool(actor)
            content = fields.get("content")
            rows.append(
                {
                    "created": str(fields.get("created") or ""),
                    "event": str(fields.get("event") or ""),
                    "group_id": str(fields.get("group_id") or ""),
                    "org_id": str(fields.get("org_id") or ""),
                    "project_id": str(fields.get("project_id") or ""),
                    "actor": actor,
                    "content_json": json.dumps(content, separators=(",", ":"), sort_keys=True)
                    if isinstance(content, dict)
                    else "",
                }
            )
    return rows, actor_found


def _fields(item: dict[str, object]) -> dict[str, object]:
    attributes = item.get("attributes")
    merged: dict[str, object] = dict(attributes) if isinstance(attributes, dict) else {}
    for key in ("created", "event", "group_id", "org_id", "project_id", "content", *_ACTOR_KEYS):
        if key in item and key not in merged:
            merged[key] = item[key]
    return merged


def _actor(fields: dict[str, object]) -> str:
    found = _actor_value(fields)
    if found:
        return found
    content = fields.get("content")
    if isinstance(content, dict):
        return _actor_value(content)
    return ""


def _actor_value(fields: dict[str, object]) -> str:
    for key in _ACTOR_KEYS:
        value = fields.get(key)
        if isinstance(value, str) and value:
            return value
        if isinstance(value, dict):
            for inner in ("id", "name", "email"):
                inner_value = value.get(inner)
                if inner_value:
                    return str(inner_value)
    return ""


def _csv_bytes(rows: list[dict[str, str]]) -> bytes:
    import csv
    import io

    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=_COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8")


def _entry(result: WriteResult, collector: str, rows: int | None) -> FileEntry:
    return FileEntry(
        path=result.path,
        sha256=result.sha256,
        bytes=result.byte_count,
        rows=rows,
        derived=False,
        collector=collector,
    )


def _stamp(moment: datetime) -> str:
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
