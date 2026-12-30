"""Ignores collector for Snyk Open Source (V1) and Snyk Code (REST Policies)."""

from __future__ import annotations

import csv
import io
import json
import os
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from common.csv_tools import count_data_rows
from common.manifest import FileEntry
from integrations.paths import ignores_path
from integrations.sink import RunWriter, WriteResult
from snyk.client import SnykClient
from snyk.collectors.results import CollectorOutcome
from snyk.deadline import Deadline
from snyk.errors import DeadlineExceeded
from snyk.ignores_api import (
    ConsistentIgnoresDisabledError,
    fetch_project_ignores,
    iter_org_ignore_policies,
)
from snyk.inventory_api import list_orgs, list_projects

COLUMNS = [
    "product",
    "org_id",
    "org_slug",
    "project_id",
    "target_id",
    "issue_id",
    "issue_type",
    "ignore_path",
    "reason_type",
    "reason",
    "created_at",
    "expires_at",
    "ignored_by",
    "ignored_by_email",
    "disregard_if_fixable",
    "approval_status",
    "approved_by",
    "approved_at",
    "approval_source",
]

_APPROVAL_EVENT_KEYWORDS = ("ignore", "policy", "approve")
_APPROVAL_WINDOW = timedelta(hours=24)


def collect_ignores(
    *,
    client: SnykClient,
    settings: Any,
    writer: RunWriter,
    run_id: str,
    started_at: datetime,
    clock: Callable[[], float],
    audit_events: list[dict[str, Any]] | None = None,
    export_ignored_counts: dict[str, int] | None = None,
    checkpoint_dir: Path | None = None,
) -> CollectorOutcome:
    """Collect ignored findings for Snyk Open Source and Snyk Code.

    Args:
        client: Shared Snyk HTTP client.
        settings: Resolved settings.
        writer: Run writer for outputs.
        run_id: Run identifier.
        started_at: UTC run start time.
        clock: Monotonic clock for deadlines.
        audit_events: Optional flattened/raw audit-log items from the same run
            used for unambiguous approval correlation.
        export_ignored_counts: Optional per-product count of ``Ignored`` rows
            from the same run's Export CSVs, for non-fatal cross-checking.
        checkpoint_dir: Optional directory for progress checkpointing.

    Returns:
        Collector outcome with files, coverage metadata, and any warnings.
    """
    if not getattr(settings, "ignores_enabled", True):
        return CollectorOutcome(
            name="ignores",
            status="succeeded",
            window={"at": _stamp(started_at)},
            extras={"enabled": False},
        )

    deadline = Deadline(settings.collector_timeout_seconds, clock)
    files: list[FileEntry] = []
    errors: list[str] = []
    warnings: list[str] = []
    consistent_ignores_disabled: list[str] = []
    projects_scanned = 0
    provenance_counts: dict[str, dict[str, int]] = {}
    crosscheck: dict[str, dict[str, int]] = {}
    checkpoint: dict[str, Any] = {"run_id": run_id, "completed_orgs": []}

    orgs = list_orgs(client, settings.snyk_group_id)
    allow = set(settings.snyk_org_ids)
    if allow:
        orgs = [org for org in orgs if str(org.get("id")) in allow]

    products = list(settings.snyk_products)
    include_expired = bool(getattr(settings, "ignores_include_expired", True))
    use_audit = bool(getattr(settings, "ignores_approval_from_audit_logs", True))
    approval_index = _index_approval_events(audit_events or []) if use_audit else []

    if "Snyk Open Source" in products:
        os_raw: list[dict[str, Any]] = []
        os_rows: list[dict[str, str]] = []
        try:
            os_raw, os_rows, scanned, os_errors = _collect_open_source(
                client=client,
                orgs=orgs,
                origins=list(settings.snyk_project_origins),
                concurrency=settings.inventory_concurrency,
                started_at=started_at,
                include_expired=include_expired,
                approval_index=approval_index,
                deadline=deadline,
                checkpoint=checkpoint,
                checkpoint_dir=checkpoint_dir,
            )
            projects_scanned += scanned
            errors.extend(os_errors)
        except DeadlineExceeded as exc:
            errors.append(f"Snyk Open Source: {exc}")
        os_files = _write_product_outputs(
            writer=writer,
            product="Snyk Open Source",
            run_id=run_id,
            started_at=started_at,
            raw_envelopes=os_raw,
            rows=os_rows,
        )
        files.extend(os_files)
        provenance_counts["Snyk Open Source"] = _count_provenance(os_rows)
        _crosscheck_product("Snyk Open Source", len(os_rows), export_ignored_counts, crosscheck, warnings)

    if "Snyk Code" in products:
        code_raw: list[dict[str, Any]] = []
        code_rows: list[dict[str, str]] = []
        try:
            code_raw, code_rows, disabled, code_errors = _collect_code(
                client=client,
                orgs=orgs,
                concurrency=settings.inventory_concurrency,
                started_at=started_at,
                include_expired=include_expired,
                approval_index=approval_index,
                deadline=deadline,
            )
            consistent_ignores_disabled.extend(disabled)
            errors.extend(code_errors)
        except DeadlineExceeded as exc:
            errors.append(f"Snyk Code: {exc}")
        code_files = _write_product_outputs(
            writer=writer,
            product="Snyk Code",
            run_id=run_id,
            started_at=started_at,
            raw_envelopes=code_raw,
            rows=code_rows,
        )
        files.extend(code_files)
        provenance_counts["Snyk Code"] = _count_provenance(code_rows)
        _crosscheck_product("Snyk Code", len(code_rows), export_ignored_counts, crosscheck, warnings)

    return CollectorOutcome(
        name="ignores",
        status="failed" if errors else "succeeded",
        error="; ".join(errors) or None,
        window={"at": _stamp(started_at)},
        files=files,
        extras={
            "products": products,
            "projects_scanned": projects_scanned,
            "consistent_ignores_disabled": sorted(consistent_ignores_disabled),
            "approval_provenance": provenance_counts,
            "export_crosscheck": crosscheck,
        },
        warnings=warnings,
    )


def _collect_open_source(
    *,
    client: SnykClient,
    orgs: list[dict[str, Any]],
    origins: list[str],
    concurrency: int,
    started_at: datetime,
    include_expired: bool,
    approval_index: list[dict[str, Any]],
    deadline: Deadline,
    checkpoint: dict[str, Any],
    checkpoint_dir: Path | None,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], int, list[str]]:
    raw_envelopes: list[dict[str, Any]] = []
    rows: list[dict[str, str]] = []
    errors: list[str] = []
    projects_scanned = 0

    def fetch_org(org: dict[str, Any]) -> tuple[str, list[dict[str, Any]], list[dict[str, str]], int]:
        org_id = str(org.get("id") or "")
        attrs = org.get("attributes") or {}
        org_slug = str(attrs.get("slug") or "")
        org_raw: list[dict[str, Any]] = []
        org_rows: list[dict[str, str]] = []
        scanned = 0
        for project in list_projects(client, org_id, origins):
            deadline.check()
            p_attrs = project.get("attributes") or {}
            if str(p_attrs.get("type") or "").lower() == "sast":
                continue
            project_id = str(project.get("id") or "")
            rel = (project.get("relationships") or {}).get("target") or {}
            target_id = str((rel.get("data") or {}).get("id") or "")
            scanned += 1
            raw_bytes, parsed = fetch_project_ignores(client, org_id, project_id)
            org_raw.append(
                {
                    "source": "v1",
                    "org_id": org_id,
                    "project_id": project_id,
                    "payload": json.loads(raw_bytes.decode("utf-8")) if raw_bytes else {},
                }
            )
            org_rows.extend(
                _normalise_v1_ignores(
                    parsed=parsed,
                    org_id=org_id,
                    org_slug=org_slug,
                    project_id=project_id,
                    target_id=target_id,
                    started_at=started_at,
                    include_expired=include_expired,
                    approval_index=approval_index,
                )
            )
        return org_id, org_raw, org_rows, scanned

    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = {pool.submit(fetch_org, org): str(org.get("id") or "") for org in orgs}
        for future in as_completed(futures):
            org_id = futures[future]
            try:
                done_org, org_raw, org_rows, scanned = future.result()
                raw_envelopes.extend(org_raw)
                rows.extend(org_rows)
                projects_scanned += scanned
                checkpoint["completed_orgs"].append(done_org)
                _write_checkpoint(checkpoint_dir, checkpoint)
            except DeadlineExceeded:
                _write_checkpoint(checkpoint_dir, checkpoint)
                raise
            except Exception as exc:
                errors.append(f"open-source org {org_id}: {exc}")

    return raw_envelopes, rows, projects_scanned, errors


def _collect_code(
    *,
    client: SnykClient,
    orgs: list[dict[str, Any]],
    concurrency: int,
    started_at: datetime,
    include_expired: bool,
    approval_index: list[dict[str, Any]],
    deadline: Deadline,
) -> tuple[list[dict[str, Any]], list[dict[str, str]], list[str], list[str]]:
    raw_envelopes: list[dict[str, Any]] = []
    rows: list[dict[str, str]] = []
    disabled: list[str] = []
    errors: list[str] = []

    def fetch_org(org: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, str]]]:
        org_id = str(org.get("id") or "")
        attrs = org.get("attributes") or {}
        org_slug = str(attrs.get("slug") or "")
        org_raw: list[dict[str, Any]] = []
        org_rows: list[dict[str, str]] = []
        for raw_bytes, parsed in iter_org_ignore_policies(client, org_id):
            deadline.check()
            org_raw.append(
                {
                    "source": "policies",
                    "org_id": org_id,
                    "payload": json.loads(raw_bytes.decode("utf-8")) if raw_bytes else {},
                }
            )
            org_rows.extend(
                _normalise_code_policies(
                    parsed=parsed,
                    org_id=org_id,
                    org_slug=org_slug,
                    started_at=started_at,
                    include_expired=include_expired,
                    approval_index=approval_index,
                )
            )
        return org_raw, org_rows

    with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
        futures = {pool.submit(fetch_org, org): str(org.get("id") or "") for org in orgs}
        for future in as_completed(futures):
            org_id = futures[future]
            try:
                org_raw, org_rows = future.result()
                raw_envelopes.extend(org_raw)
                rows.extend(org_rows)
            except ConsistentIgnoresDisabledError:
                disabled.append(org_id)
            except DeadlineExceeded:
                raise
            except Exception as exc:
                errors.append(f"code org {org_id}: {exc}")

    return raw_envelopes, rows, disabled, errors


def _normalise_v1_ignores(
    *,
    parsed: dict[str, Any],
    org_id: str,
    org_slug: str,
    project_id: str,
    target_id: str,
    started_at: datetime,
    include_expired: bool,
    approval_index: list[dict[str, Any]],
) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for issue_id, entries in parsed.items():
        if not isinstance(entries, list):
            continue
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            for ignore_path, detail in entry.items():
                if not isinstance(detail, dict):
                    continue
                expires_at = str(detail.get("expires") or "")
                if not include_expired and _is_expired(expires_at, started_at):
                    continue
                created_at = str(detail.get("created") or "")
                ignored_by_obj = detail.get("ignoredBy") or {}
                ignored_by = str(ignored_by_obj.get("name") or ignored_by_obj.get("id") or "")
                ignored_by_email = str(ignored_by_obj.get("email") or "")
                approval_status, approved_by, approved_at, approval_source = _resolve_approval(
                    source_name="v1",
                    source_status=str(detail.get("approvalStatus") or ""),
                    source_by=str(detail.get("approvedBy") or ""),
                    source_at=str(detail.get("approvedAt") or ""),
                    org_id=org_id,
                    project_id=project_id,
                    created_at=created_at,
                    approval_index=approval_index,
                )
                rows.append(
                    {
                        "product": "Snyk Open Source",
                        "org_id": org_id,
                        "org_slug": org_slug,
                        "project_id": project_id,
                        "target_id": target_id,
                        "issue_id": str(issue_id),
                        "issue_type": "vuln",
                        "ignore_path": str(ignore_path),
                        "reason_type": str(detail.get("reasonType") or ""),
                        "reason": str(detail.get("reason") or ""),
                        "created_at": created_at,
                        "expires_at": expires_at,
                        "ignored_by": ignored_by,
                        "ignored_by_email": ignored_by_email,
                        "disregard_if_fixable": str(bool(detail.get("disregardIfFixable", False))).lower(),
                        "approval_status": approval_status,
                        "approved_by": approved_by,
                        "approved_at": approved_at,
                        "approval_source": approval_source,
                    }
                )
    return rows


def _normalise_code_policies(
    *,
    parsed: dict[str, Any],
    org_id: str,
    org_slug: str,
    started_at: datetime,
    include_expired: bool,
    approval_index: list[dict[str, Any]],
) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for item in parsed.get("data") or []:
        if not isinstance(item, dict):
            continue
        attrs = item.get("attributes") or {}
        action = attrs.get("action") or {}
        action_data = action.get("data") if isinstance(action, dict) else {}
        if not isinstance(action_data, dict):
            action_data = {}
        expires_at = str(action_data.get("expires") or attrs.get("expires_at") or "")
        if not include_expired and _is_expired(expires_at, started_at):
            continue
        created_at = str(attrs.get("created_at") or "")
        created_by = attrs.get("created_by") or {}
        ignored_by = (
            str(created_by.get("name") or created_by.get("id") or "")
            if isinstance(created_by, dict)
            else str(created_by)
        )
        ignored_by_email = str(created_by.get("email") or "") if isinstance(created_by, dict) else ""
        review = attrs.get("review") or {}
        if isinstance(review, str):
            source_status, source_by, source_at = review, "", ""
        elif isinstance(review, dict):
            source_status = str(review.get("status") or "")
            source_by = str(review.get("reviewer") or review.get("approved_by") or "")
            source_at = str(review.get("reviewed_at") or review.get("approved_at") or "")
        else:
            source_status, source_by, source_at = "", "", ""
        project_id = str(attrs.get("project_id") or "")
        target_id = str(attrs.get("target_id") or "")
        approval_status, approved_by, approved_at, approval_source = _resolve_approval(
            source_name="policy",
            source_status=source_status,
            source_by=source_by,
            source_at=source_at,
            org_id=org_id,
            project_id=project_id,
            created_at=created_at,
            approval_index=approval_index,
        )
        rows.append(
            {
                "product": "Snyk Code",
                "org_id": org_id,
                "org_slug": org_slug,
                "project_id": project_id,
                "target_id": target_id,
                "issue_id": str(attrs.get("issue_id") or item.get("id") or ""),
                "issue_type": "code",
                "ignore_path": str(attrs.get("ignore_path") or "*"),
                "reason_type": str(action_data.get("ignore_type") or attrs.get("reason_type") or ""),
                "reason": str(action_data.get("reason") or attrs.get("reason") or ""),
                "created_at": created_at,
                "expires_at": expires_at,
                "ignored_by": ignored_by,
                "ignored_by_email": ignored_by_email,
                "disregard_if_fixable": "false",
                "approval_status": approval_status,
                "approved_by": approved_by,
                "approved_at": approved_at,
                "approval_source": approval_source,
            }
        )
    return rows


def _index_approval_events(audit_events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    indexed: list[dict[str, Any]] = []
    for idx, event in enumerate(audit_events):
        name = str(event.get("event") or "").lower()
        if not any(kw in name for kw in _APPROVAL_EVENT_KEYWORDS):
            continue
        actor = str(event.get("user_id") or event.get("actor") or "")
        if not actor:
            continue
        indexed.append(
            {
                "ref": f"{event.get('event') or 'event'}@{event.get('created') or idx}",
                "org_id": str(event.get("org_id") or ""),
                "project_id": str(event.get("project_id") or ""),
                "created": _parse_iso(str(event.get("created") or "")),
                "created_raw": str(event.get("created") or ""),
                "actor": actor,
            }
        )
    return indexed


def _resolve_approval(
    *,
    source_name: str,
    source_status: str,
    source_by: str,
    source_at: str,
    org_id: str,
    project_id: str,
    created_at: str,
    approval_index: list[dict[str, Any]],
) -> tuple[str, str, str, str]:
    if source_by:
        return source_status, source_by, source_at, source_name
    created_dt = _parse_iso(created_at)
    if approval_index and created_dt is not None:
        matches = [
            ev
            for ev in approval_index
            if ev["org_id"] == org_id
            and (not project_id or ev["project_id"] == project_id)
            and ev["created"] is not None
            and abs(ev["created"] - created_dt) <= _APPROVAL_WINDOW
        ]
        if len(matches) == 1:
            match = matches[0]
            return source_status, match["actor"], match["created_raw"], f"audit-log:{match['ref']}"
    return source_status, "", "", "unavailable"


def _write_product_outputs(
    *,
    writer: RunWriter,
    product: str,
    run_id: str,
    started_at: datetime,
    raw_envelopes: list[dict[str, Any]],
    rows: list[dict[str, str]],
) -> list[FileEntry]:
    raw_bytes = json.dumps(raw_envelopes, separators=(",", ":"), sort_keys=True).encode("utf-8")
    csv_bytes = _csv_bytes(rows)
    raw_path = ignores_path(product, run_id, started_at, "raw")
    csv_path = ignores_path(product, run_id, started_at, "csv")
    raw_result = writer.write(raw_path, raw_bytes, {"run_id": run_id})
    csv_result = writer.write(csv_path, csv_bytes, {"run_id": run_id})
    return [
        _entry(raw_result, rows=None, derived=False),
        _entry(
            csv_result,
            rows=count_data_rows(csv_bytes),
            derived=True,
            source_path=raw_result.path,
            source_sha256=raw_result.sha256,
        ),
    ]


def _entry(
    result: WriteResult,
    *,
    rows: int | None,
    derived: bool,
    source_path: str | None = None,
    source_sha256: str | None = None,
) -> FileEntry:
    return FileEntry(
        path=result.path,
        sha256=result.sha256,
        bytes=result.byte_count,
        rows=rows,
        derived=derived,
        collector="ignores",
        source_path=source_path,
        source_sha256=source_sha256,
    )


def _csv_bytes(rows: list[dict[str, str]]) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8")


def _count_provenance(rows: list[dict[str, str]]) -> dict[str, int]:
    counts = {"source": 0, "audit-log": 0, "unavailable": 0}
    for row in rows:
        src = row.get("approval_source") or "unavailable"
        if src == "unavailable":
            counts["unavailable"] += 1
        elif src.startswith("audit-log"):
            counts["audit-log"] += 1
        else:
            counts["source"] += 1
    return counts


def _crosscheck_product(
    product: str,
    ignores_rows: int,
    export_ignored_counts: dict[str, int] | None,
    crosscheck: dict[str, dict[str, int]],
    warnings: list[str],
) -> None:
    if export_ignored_counts is None or product not in export_ignored_counts:
        return
    export_count = export_ignored_counts[product]
    delta = ignores_rows - export_count
    crosscheck[product] = {
        "export_ignored_rows": export_count,
        "ignores_rows": ignores_rows,
        "delta": delta,
    }
    if delta != 0:
        warnings.append(
            f"{product}: Export CSV had {export_count} Ignored rows vs {ignores_rows} ignore rows (delta {delta:+d})"
        )


def _write_checkpoint(checkpoint_dir: Path | None, checkpoint: dict[str, Any]) -> None:
    if checkpoint_dir is None:
        return
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    target = checkpoint_dir / "ignores_checkpoint.json"
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(checkpoint, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, target)


def _parse_iso(value: str) -> datetime | None:
    if not value:
        return None
    try:
        cleaned = value.replace("Z", "+00:00")
        parsed = datetime.fromisoformat(cleaned)
        return parsed if parsed.tzinfo else parsed.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def _is_expired(expires_at: str, started_at: datetime) -> bool:
    expires_dt = _parse_iso(expires_at)
    if expires_dt is None:
        return False
    ref = started_at if started_at.tzinfo else started_at.replace(tzinfo=timezone.utc)
    return expires_dt < ref


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
