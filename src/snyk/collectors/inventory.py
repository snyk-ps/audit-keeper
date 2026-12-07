"""Inventory collector: Orgs, projects and targets, with bounded concurrency."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from typing import Any

from common.manifest import FileEntry
from config.settings import Settings
from integrations.paths import inventory_path
from integrations.sink import RunWriter
from snyk.client import SnykClient
from snyk.collectors.results import CollectorOutcome
from snyk.deadline import Deadline
from snyk.inventory_api import list_orgs, list_projects, list_targets

_ORG_COLUMNS = ["org_id", "name", "slug", "group_id", "created", "in_scope"]
_PROJECT_COLUMNS = [
    "project_id",
    "org_id",
    "name",
    "type",
    "origin",
    "status",
    "target_id",
    "target_reference",
    "target_file",
    "created",
    "business_criticality",
    "lifecycle",
    "environment",
    "tags",
]
_TARGET_COLUMNS = ["target_id", "org_id", "display_name", "url", "is_private", "created"]


def collect_inventory(
    *,
    client: SnykClient,
    settings: Settings,
    writer: RunWriter,
    run_id: str,
    started_at: datetime,
    clock: Callable[[], float],
) -> CollectorOutcome:
    """Write the Org, project and target snapshot.

    One Org failing does not stop the others. Any such failure marks the
    collector failed, and the files for the Orgs that succeeded are kept.

    Args:
        client: Snyk client.
        settings: Resolved settings.
        writer: Run writer.
        run_id: Run identifier.
        started_at: Capture time.
        clock: Clock for the collector deadline.

    Returns:
        The collector outcome.
    """
    deadline = Deadline(settings.collector_timeout_seconds, clock)
    deadline.check()
    orgs = list_orgs(client, settings.snyk_group_id)
    allow = set(settings.snyk_org_ids)
    in_scope = [org for org in orgs if not allow or str(org.get("id")) in allow]
    project_rows: list[dict[str, str]] = []
    target_rows: list[dict[str, str]] = []
    errors: list[str] = []
    workers = max(1, settings.inventory_concurrency)
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(_fetch_org, client, str(org.get("id")), settings.snyk_project_origins): org
            for org in in_scope
        }
        for future in as_completed(futures):
            org = futures[future]
            org_id = str(org.get("id"))
            try:
                projects, targets = future.result()
            except Exception as exc:
                errors.append(f"{org_id}: {exc}")
                continue
            project_rows.extend(projects)
            target_rows.extend(targets)
    files = [
        _write(writer, "orgs", run_id, started_at, _ORG_COLUMNS, [_org_row(org, settings.snyk_group_id, allow) for org in orgs]),
        _write(writer, "projects", run_id, started_at, _PROJECT_COLUMNS, project_rows),
        _write(writer, "targets", run_id, started_at, _TARGET_COLUMNS, target_rows),
    ]
    return CollectorOutcome(
        name="inventory",
        status="failed" if errors else "succeeded",
        error="; ".join(errors) or None,
        window={"at": _stamp(started_at)},
        files=files,
    )


def _fetch_org(
    client: SnykClient,
    org_id: str,
    origins: list[str],
) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    projects = [_project_row(item, org_id) for item in list_projects(client, org_id, origins)]
    targets = [_target_row(item, org_id) for item in list_targets(client, org_id)]
    return projects, targets


def _org_row(item: dict[str, Any], group_id: str, allow: set[str]) -> dict[str, str]:
    org_id = str(item.get("id") or "")
    return {
        "org_id": org_id,
        "name": _text(item, "name"),
        "slug": _text(item, "slug"),
        "group_id": _text(item, "group_id") or group_id,
        "created": _text(item, "created"),
        "in_scope": "true" if not allow or org_id in allow else "false",
    }


def _project_row(item: dict[str, Any], org_id: str) -> dict[str, str]:
    target = _relationship_id(item, "target")
    return {
        "project_id": str(item.get("id") or ""),
        "org_id": org_id,
        "name": _text(item, "name"),
        "type": _text(item, "type"),
        "origin": _text(item, "origin"),
        "status": _text(item, "status"),
        "target_id": target or _text(item, "target_id"),
        "target_reference": _text(item, "target_reference"),
        "target_file": _text(item, "target_file"),
        "created": _text(item, "created"),
        "business_criticality": _jsonish(item, "business_criticality"),
        "lifecycle": _jsonish(item, "lifecycle"),
        "environment": _jsonish(item, "environment"),
        "tags": _jsonish(item, "tags"),
    }


def _target_row(item: dict[str, Any], org_id: str) -> dict[str, str]:
    return {
        "target_id": str(item.get("id") or ""),
        "org_id": org_id,
        "display_name": _text(item, "display_name"),
        "url": _text(item, "url"),
        "is_private": _text(item, "is_private"),
        "created": _text(item, "created"),
    }


def _text(item: dict[str, Any], name: str) -> str:
    attributes = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
    value = attributes.get(name, "")
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"), sort_keys=True)
    return str(value)


def _jsonish(item: dict[str, Any], name: str) -> str:
    attributes = item.get("attributes") if isinstance(item.get("attributes"), dict) else {}
    value = attributes.get(name)
    if isinstance(value, (dict, list)):
        return json.dumps(value, separators=(",", ":"), sort_keys=True)
    return "" if value is None else str(value)


def _relationship_id(item: dict[str, Any], name: str) -> str:
    relationships = item.get("relationships")
    if not isinstance(relationships, dict):
        return ""
    relation = relationships.get(name)
    if not isinstance(relation, dict):
        return ""
    data = relation.get("data")
    if isinstance(data, dict):
        return str(data.get("id") or "")
    return ""


def _stamp(moment: datetime) -> str:
    from datetime import timezone

    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _write(
    writer: RunWriter,
    name: str,
    run_id: str,
    started_at: datetime,
    columns: list[str],
    rows: list[dict[str, str]],
) -> FileEntry:
    buffer = io.StringIO(newline="")
    csv_writer = csv.DictWriter(buffer, fieldnames=columns, lineterminator="\n")
    csv_writer.writeheader()
    csv_writer.writerows(rows)
    payload = buffer.getvalue().encode("utf-8")
    path = inventory_path(name, run_id, started_at)
    result = writer.write(path, payload, {"run_id": run_id})
    return FileEntry(
        path=result.path,
        sha256=result.sha256,
        bytes=result.byte_count,
        rows=len(rows),
        derived=False,
        collector="inventory",
    )
