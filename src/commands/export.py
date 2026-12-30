"""The ``export`` command."""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from common.logging import configure_logging, set_redacted_secrets
from common.manifest import CollectorRecord, build_manifest, config_hash
from common.run_id import new_run_id
from common.state import StateStore
from config.errors import ConfigurationError
from config.settings import LoadedSettings
from integrations.azure import AzureBlobSink
from integrations.local_sink import LocalSink
from integrations.paths import ignores_path, issues_path, manifest_path
from integrations.sink import RunWriter
from snyk.client import SnykClient
from snyk.collectors.audit_logs import collect_audit_logs
from snyk.collectors.ignores import collect_ignores
from snyk.collectors.inventory import collect_inventory
from snyk.collectors.issues import collect_issues, reserve_export_post
from snyk.collectors.results import CollectorOutcome
from snyk.versions import versions_from_settings

COLLECTORS = ("issues", "audit-logs", "inventory", "ignores")


def parse_collectors(value: str) -> list[str]:
    """Parse a comma-separated collector list.

    Args:
        value: The ``--collectors`` value.

    Returns:
        Collector names in the order given.

    Raises:
        ConfigurationError: A name is not one of the three collectors.
    """
    names = [part.strip() for part in value.split(",") if part.strip()]
    unknown = [name for name in names if name not in COLLECTORS]
    if unknown or not names:
        known = ", ".join(COLLECTORS)
        raise ConfigurationError(f"unknown collector: {', '.join(unknown) or value}. Choose from {known}")
    return names


def run_export(args: Any, loaded: LoadedSettings) -> int:
    """Run the selected collectors, or print the plan for a dry run.

    Args:
        args: Parsed export arguments.
        loaded: Validated settings.

    Returns:
        0 when every selected collector succeeded, 2 when any failed.
    """
    settings = loaded.settings
    names = parse_collectors(args.collectors)
    if args.out is not None:
        settings.output_dir = Path(args.out)
    started = datetime.now(timezone.utc)
    run_id = args.run_id or new_run_id(started)
    if args.dry_run:
        print(_plan(settings, names, run_id, started, args.split_by_org))
        return 0
    sink: OutputSink
    if settings.output_sink == "azure":
        sink = AzureBlobSink(
            settings.azure_storage_account_url or "",
            settings.azure_container or "",
        )
    else:
        sink = LocalSink(Path(settings.output_dir))
    set_redacted_secrets([settings.snyk_token.get_secret_value()])
    configure_logging(settings.log_level)
    client = build_client(settings, run_id)
    try:
        writer = RunWriter(sink)
        state = StateStore(Path(settings.state_dir))
        outcomes = _run_collectors(names, client, settings, writer, sink, state, run_id, started, args.split_by_org)
        finished = datetime.now(timezone.utc)
        document = build_manifest(
            run_id=run_id,
            tool_version=_tool_version(),
            started_at=_stamp(started),
            finished_at=_stamp(finished),
            collectors=[
                CollectorRecord(
                    item.name,
                    item.status,
                    item.error,
                    item.window,
                    item.extras,
                    item.warnings,
                )
                for item in outcomes
            ],
            files=[entry for item in outcomes for entry in item.files],
            config_digest=config_hash(settings.non_secret_dict()),
            api_versions=versions_from_settings(settings),
        )
        payload = json.dumps(document, indent=2).encode("utf-8")
        writer.commit_manifest(manifest_path(run_id, started), payload)
    finally:
        client.close()
    print(manifest_path(run_id, started))
    return 2 if any(item.status != "succeeded" for item in outcomes) else 0


def build_client(settings: Any, run_id: str, transport: Any = None) -> SnykClient:
    """Construct the Snyk client for a run.

    Args:
        settings: Resolved settings.
        run_id: Run identifier.
        transport: Optional httpx transport.

    Returns:
        An open client. The caller closes it.
    """
    return SnykClient(
        token=settings.snyk_token.get_secret_value(),
        api_base=settings.snyk_api_base,
        versions=versions_from_settings(settings),
        run_id=run_id,
        connect_timeout=settings.http_connect_timeout_seconds,
        read_timeout=settings.http_read_timeout_seconds,
        max_attempts=settings.http_max_attempts,
        transport=transport,
    )


def _run_collectors(
    names: list[str],
    client: SnykClient,
    settings: Any,
    writer: RunWriter,
    sink: LocalSink,
    state: StateStore,
    run_id: str,
    started: datetime,
    split_by_org: bool,
) -> list[CollectorOutcome]:
    outcomes: list[CollectorOutcome] = []
    for name in names:
        try:
            if name == "issues":
                outcome = collect_issues(
                    client=client,
                    settings=settings,
                    writer=writer,
                    read_stored=sink.read,
                    reserve_post=lambda when: reserve_export_post(state, settings, when),
                    run_id=run_id,
                    started_at=started,
                    split_by_org=split_by_org,
                    sleeper=time.sleep,
                    clock=time.monotonic,
                )
            elif name == "audit-logs":
                outcome = collect_audit_logs(
                    client=client,
                    settings=settings,
                    writer=writer,
                    watermark_of=state.watermark,
                    set_watermark=state.set_watermark,
                    run_id=run_id,
                    started_at=started,
                    clock=time.monotonic,
                )
            elif name == "inventory":
                outcome = collect_inventory(
                    client=client,
                    settings=settings,
                    writer=writer,
                    run_id=run_id,
                    started_at=started,
                    clock=time.monotonic,
                )
            else:
                outcome = collect_ignores(
                    client=client,
                    settings=settings,
                    writer=writer,
                    run_id=run_id,
                    started_at=started,
                    clock=time.monotonic,
                    audit_events=_load_audit_events(outcomes, sink),
                    export_ignored_counts=_count_export_ignored(outcomes, sink),
                    checkpoint_dir=Path(settings.state_dir),
                )
        except Exception as exc:
            outcome = CollectorOutcome(name=name, status="failed", error=str(exc))
        outcomes.append(outcome)
    return outcomes


def _load_audit_events(outcomes: list[CollectorOutcome], sink: LocalSink) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for outcome in outcomes:
        if outcome.name != "audit-logs":
            continue
        for entry in outcome.files:
            if not entry.path.endswith(".json"):
                continue
            try:
                pages = json.loads(sink.read(entry.path).decode("utf-8"))
            except Exception:
                continue
            for page in pages if isinstance(pages, list) else []:
                data = page.get("data") if isinstance(page, dict) else None
                items = data.get("items") if isinstance(data, dict) else (data if isinstance(data, list) else [])
                for item in items if isinstance(items, list) else []:
                    if isinstance(item, dict):
                        events.append(item)
    return events


def _count_export_ignored(outcomes: list[CollectorOutcome], sink: LocalSink) -> dict[str, int]:
    import csv
    import io

    counts: dict[str, int] = {}
    for outcome in outcomes:
        if outcome.name != "issues":
            continue
        for entry in outcome.files:
            if entry.derived or not entry.path.endswith(".csv"):
                continue
            try:
                text = sink.read(entry.path).decode("utf-8")
            except Exception:
                continue
            for row in csv.DictReader(io.StringIO(text)):
                product = row.get("PRODUCT_NAME") or ""
                if not product:
                    continue
                counts.setdefault(product, 0)
                if row.get("ISSUE_STATUS") == "Ignored":
                    counts[product] += 1
    return counts


def _plan(settings: Any, names: list[str], run_id: str, started: datetime, split_by_org: bool) -> str:
    lines = [
        f"run_id={run_id}",
        f"collectors={','.join(names)}",
        f"products={','.join(settings.snyk_products)}",
        f"manifest={manifest_path(run_id, started)}",
        "dry_run=true",
    ]
    if "issues" in names:
        for product in settings.snyk_products:
            lines.append(f"issues={issues_path(product, run_id, started)}")
            if split_by_org:
                lines.append(f"issues_split={issues_path(product, run_id, started, org_slug='{org_slug}')}")
    if "audit-logs" in names:
        lines.append(f"audit_logs=audit-logs/{{scope}}/{started.strftime('%Y/%m/%d')}/{run_id}/audit_log.json")
    if "inventory" in names:
        lines.append(f"inventory=inventory/{started.strftime('%Y/%m/%d')}/{run_id}/orgs.csv")
    if "ignores" in names:
        for product in settings.snyk_products:
            lines.append(f"ignores_raw={ignores_path(product, run_id, started, 'raw')}")
            lines.append(f"ignores_csv={ignores_path(product, run_id, started, 'csv')}")
    return "\n".join(lines)


def _tool_version() -> str:
    path = Path(__file__).resolve().parents[2] / "VERSION"
    return path.read_text(encoding="utf-8").strip()


def _stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
