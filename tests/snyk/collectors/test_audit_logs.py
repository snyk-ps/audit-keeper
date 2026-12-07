"""Tests for the audit-log collector."""

import json
import threading
from datetime import datetime, timezone

from commands.export import build_client
from common.state import StateStore
from config.settings import load_settings
from integrations.local_sink import LocalSink
from integrations.sink import RunWriter
from scripts.fake_snyk_api import GROUP_ID, FakeSnykServer
from snyk.collectors.audit_logs import collect_audit_logs

TOKEN = "snyk-test-token-do-not-log"
STARTED = datetime(2026, 11, 6, 14, tzinfo=timezone.utc)


def _run(monkeypatch, server, tmp_path, **extra):
    monkeypatch.setenv("SNYK_TOKEN", TOKEN)
    monkeypatch.setenv("SNYK_GROUP_ID", GROUP_ID)
    monkeypatch.setenv("SNYK_API_BASE", server.base_url)
    for key, value in extra.items():
        monkeypatch.setenv(key, value)
    settings = load_settings().settings
    state = StateStore(tmp_path / "state")
    client = build_client(settings, "run-1")
    sink = LocalSink(tmp_path / "out")
    try:
        return collect_audit_logs(
            client=client,
            settings=settings,
            writer=RunWriter(sink),
            watermark_of=state.watermark,
            set_watermark=state.set_watermark,
            run_id="run-1",
            started_at=STARTED,
            clock=lambda: 0,
        ), state, sink
    finally:
        client.close()


def test_pagination_watermark_and_actor(monkeypatch, tmp_path) -> None:
    """Pages are kept raw, the actor inside content is found, and the watermark advances."""
    server = FakeSnykServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        outcome, state, sink = _run(monkeypatch, server, tmp_path)
    finally:
        server.shutdown()
    assert outcome.status == "succeeded"
    raw = json.loads(sink.read(outcome.files[0].path))
    assert len(raw) == 2
    assert outcome.extras["actor_found"]["group"] is True
    assert state.watermark("group") == "2026-11-06T14:00:00Z"
    assert outcome.extras["windows"]["group"]["from"] == "2026-08-08T14:00:00Z"
    csv_entry = outcome.files[1]
    assert csv_entry.rows == 150


def test_empty_window_still_writes_files(monkeypatch, tmp_path) -> None:
    """A window with no events still produces a header and advances the watermark."""
    import httpx

    monkeypatch.setenv("SNYK_TOKEN", TOKEN)
    monkeypatch.setenv("SNYK_GROUP_ID", GROUP_ID)
    monkeypatch.setenv("SNYK_API_BASE", "http://snyk.test")
    settings = load_settings().settings

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"data": [], "links": {}})

    client = build_client(settings, "run", httpx.MockTransport(handler))
    state = StateStore(tmp_path / "state")
    sink = LocalSink(tmp_path / "out")
    outcome = collect_audit_logs(
        client=client,
        settings=settings,
        writer=RunWriter(sink),
        watermark_of=state.watermark,
        set_watermark=state.set_watermark,
        run_id="run-1",
        started_at=STARTED,
        clock=lambda: 0,
    )
    client.close()
    assert outcome.status == "succeeded"
    assert outcome.files[1].rows == 0
    assert state.watermark("group") == "2026-11-06T14:00:00Z"
    assert outcome.extras["actor_found"]["group"] is False


def test_watermark_does_not_advance_when_the_write_fails(monkeypatch, tmp_path) -> None:
    """A failed write leaves the previous watermark in place."""
    server = FakeSnykServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setenv("SNYK_TOKEN", TOKEN)
        monkeypatch.setenv("SNYK_GROUP_ID", GROUP_ID)
        monkeypatch.setenv("SNYK_API_BASE", server.base_url)
        settings = load_settings().settings
        state = StateStore(tmp_path / "state")
        state.set_watermark("group", "2026-11-01T00:00:00Z")
        client = build_client(settings, "run")
        sink = LocalSink(tmp_path / "out")
        writer = RunWriter(sink)
        writer.committed = True
        outcome = collect_audit_logs(
            client=client,
            settings=settings,
            writer=writer,
            watermark_of=state.watermark,
            set_watermark=state.set_watermark,
            run_id="run-1",
            started_at=STARTED,
            clock=lambda: 0,
        )
        client.close()
    finally:
        server.shutdown()
    assert outcome.status == "failed"
    assert state.watermark("group") == "2026-11-01T00:00:00Z"


def test_one_org_failing_keeps_the_group(monkeypatch, tmp_path) -> None:
    """A failed Org scope is recorded and the Group files are still stored."""
    import httpx

    monkeypatch.setenv("SNYK_TOKEN", TOKEN)
    monkeypatch.setenv("SNYK_GROUP_ID", GROUP_ID)
    monkeypatch.setenv("SNYK_API_BASE", "http://snyk.test")
    monkeypatch.setenv("AUDIT_LOG_INCLUDE_ORGS", "true")
    monkeypatch.setenv("SNYK_ORG_IDS", "good-org,bad-org")
    monkeypatch.setenv("HTTP_MAX_ATTEMPTS", "1")
    settings = load_settings().settings

    def handler(request: httpx.Request) -> httpx.Response:
        if "/orgs/bad-org/" in request.url.path:
            return httpx.Response(500, json={"errors": [{"detail": "fabricated"}]})
        return httpx.Response(200, json={"data": [], "links": {}})

    client = build_client(settings, "run", httpx.MockTransport(handler))
    state = StateStore(tmp_path / "state")
    sink = LocalSink(tmp_path / "out")
    outcome = collect_audit_logs(
        client=client,
        settings=settings,
        writer=RunWriter(sink),
        watermark_of=state.watermark,
        set_watermark=state.set_watermark,
        run_id="run-1",
        started_at=STARTED,
        clock=lambda: 0,
    )
    client.close()
    assert outcome.status == "failed"
    assert "bad-org" in (outcome.error or "")
    assert state.watermark("group") == "2026-11-06T14:00:00Z"
    assert state.watermark("org-bad-org") is None
    assert any("audit-logs/group/" in item.path for item in outcome.files)
