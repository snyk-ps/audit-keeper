"""Tests for the ignores collector."""

import csv
import io
import json
import threading
from datetime import datetime, timezone

import httpx

from commands.export import build_client
from config.settings import load_settings
from integrations.local_sink import LocalSink
from integrations.sink import RunWriter
from scripts.fake_snyk_api import GROUP_ID, ORGS, FakeSnykServer
from snyk.collectors.ignores import COLUMNS, collect_ignores

TOKEN = "snyk-test-token-do-not-log"
STARTED = datetime(2026, 11, 6, 14, tzinfo=timezone.utc)


def _run(monkeypatch, server, tmp_path, *, audit_events=None, export_ignored_counts=None, **extra):
    monkeypatch.setenv("SNYK_TOKEN", TOKEN)
    monkeypatch.setenv("SNYK_GROUP_ID", GROUP_ID)
    monkeypatch.setenv("SNYK_API_BASE", server.base_url)
    for key, value in extra.items():
        monkeypatch.setenv(key, value)
    settings = load_settings().settings
    client = build_client(settings, "run-1")
    sink = LocalSink(tmp_path / "out")
    try:
        return (
            collect_ignores(
                client=client,
                settings=settings,
                writer=RunWriter(sink),
                run_id="run-1",
                started_at=STARTED,
                clock=lambda: 0.0,
                audit_events=audit_events,
                export_ignored_counts=export_ignored_counts,
                checkpoint_dir=tmp_path / "state",
            ),
            sink,
        )
    finally:
        client.close()


def test_collect_ignores_both_products_and_lineage(monkeypatch, tmp_path) -> None:
    """Both products write raw JSON and derived 19-column CSV with source_path/source_sha256."""
    server = FakeSnykServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        outcome, sink = _run(monkeypatch, server, tmp_path)
    finally:
        server.shutdown()
    assert outcome.status == "succeeded"
    assert outcome.extras["projects_scanned"] > 0
    raw_entries = [f for f in outcome.files if not f.derived]
    csv_entries = [f for f in outcome.files if f.derived]
    assert len(raw_entries) == 2
    assert len(csv_entries) == 2
    raw_by_path = {f.path: f for f in raw_entries}
    for entry in csv_entries:
        assert entry.source_path in raw_by_path
        assert entry.source_sha256 == raw_by_path[entry.source_path].sha256
        reader = csv.DictReader(io.StringIO(sink.read(entry.path).decode("utf-8")))
        assert reader.fieldnames == COLUMNS


def test_consistent_ignores_disabled_recorded_without_failure(monkeypatch, tmp_path) -> None:
    """An Org with Consistent Ignores disabled is recorded in extras and does not fail."""
    server = FakeSnykServer(consistent_ignores_disabled_org=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        outcome, _sink = _run(monkeypatch, server, tmp_path, SNYK_PRODUCTS="Snyk Code")
    finally:
        server.shutdown()
    assert outcome.status == "succeeded"
    assert ORGS[0]["id"] in outcome.extras["consistent_ignores_disabled"]


def test_expired_ignores_excluded_when_configured(monkeypatch, tmp_path) -> None:
    """IGNORES_INCLUDE_EXPIRED=false omits expired rows from CSV while keeping raw JSON."""
    server = FakeSnykServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        all_outcome, _ = _run(monkeypatch, server, tmp_path / "all", SNYK_PRODUCTS="Snyk Open Source")
        active_outcome, _ = _run(
            monkeypatch,
            server,
            tmp_path / "active",
            SNYK_PRODUCTS="Snyk Open Source",
            IGNORES_INCLUDE_EXPIRED="false",
        )
    finally:
        server.shutdown()
    all_csv = next(f for f in all_outcome.files if f.derived)
    active_csv = next(f for f in active_outcome.files if f.derived)
    assert (active_csv.rows or 0) < (all_csv.rows or 0)


def test_approval_correlation_and_crosscheck_warning(monkeypatch, tmp_path) -> None:
    """Unambiguous audit-log approval populates approved_by; Export delta emits a non-fatal warning."""
    server = FakeSnykServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    audit_events = [
        {
            "event": "org.ignore.approve",
            "org_id": ORGS[0]["id"],
            "project_id": f"{ORGS[0]['id'][:8]}-project-2",
            "created": "2026-11-01T00:10:00Z",
            "user_id": "approver-from-audit",
        }
    ]
    try:
        outcome, sink = _run(
            monkeypatch,
            server,
            tmp_path,
            SNYK_PRODUCTS="Snyk Open Source",
            audit_events=audit_events,
            export_ignored_counts={"Snyk Open Source": 999},
        )
    finally:
        server.shutdown()
    assert outcome.status == "succeeded"
    assert outcome.warnings and "delta" in outcome.warnings[0]
    assert outcome.extras["approval_provenance"]["Snyk Open Source"]["audit-log"] >= 1
    csv_entry = next(f for f in outcome.files if f.derived)
    rows = list(csv.DictReader(io.StringIO(sink.read(csv_entry.path).decode("utf-8"))))
    assert any(r["approved_by"] == "approver-from-audit" and r["approval_source"].startswith("audit-log:") for r in rows)


def test_deadline_stops_cleanly_and_checkpoints(monkeypatch, tmp_path) -> None:
    """A collector deadline marks ignores failed cleanly."""
    monkeypatch.setenv("SNYK_TOKEN", TOKEN)
    monkeypatch.setenv("SNYK_GROUP_ID", GROUP_ID)
    monkeypatch.setenv("SNYK_API_BASE", "http://snyk.test")
    monkeypatch.setenv("SNYK_PRODUCTS", "Snyk Code")
    monkeypatch.setenv("COLLECTOR_TIMEOUT_SECONDS", "1")
    settings = load_settings().settings
    ticks = iter([0.0, 5.0, 5.0, 5.0])

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/orgs"):
            return httpx.Response(200, json={"data": [{"id": "o1", "attributes": {"slug": "s1"}}], "links": {}})
        return httpx.Response(200, json={"data": [], "links": {}})

    client = build_client(settings, "run-1", httpx.MockTransport(handler))
    sink = LocalSink(tmp_path / "out")
    outcome = collect_ignores(
        client=client,
        settings=settings,
        writer=RunWriter(sink),
        run_id="run-1",
        started_at=STARTED,
        clock=lambda: next(ticks, 5.0),
        checkpoint_dir=tmp_path / "state",
    )
    client.close()
    assert outcome.status == "failed"
    assert "exceeded" in (outcome.error or "").lower() or "timeout" in (outcome.error or "").lower()
    assert json.loads(sink.read(outcome.files[0].path).decode("utf-8")) == []
