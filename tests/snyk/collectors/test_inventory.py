"""Tests for the inventory collector."""

import threading
from datetime import datetime, timezone

from commands.export import build_client
from config.settings import load_settings
from integrations.local_sink import LocalSink
from integrations.sink import RunWriter
from scripts.fake_snyk_api import GROUP_ID, ORGS, FakeSnykServer
from snyk.collectors.inventory import collect_inventory

TOKEN = "snyk-test-token-do-not-log"


def _run(monkeypatch, server, tmp_path, **extra):
    monkeypatch.setenv("SNYK_TOKEN", TOKEN)
    monkeypatch.setenv("SNYK_GROUP_ID", GROUP_ID)
    monkeypatch.setenv("SNYK_API_BASE", server.base_url)
    monkeypatch.setenv("INVENTORY_CONCURRENCY", "5")
    for key, value in extra.items():
        monkeypatch.setenv(key, value)
    settings = load_settings().settings
    client = build_client(settings, "run-1")
    sink = LocalSink(tmp_path)
    try:
        return collect_inventory(
            client=client,
            settings=settings,
            writer=RunWriter(sink),
            run_id="run-1",
            started_at=datetime(2026, 11, 6, tzinfo=timezone.utc),
            clock=lambda: 0,
        ), sink
    finally:
        client.close()


def test_all_orgs_and_zero_issue_projects(monkeypatch, tmp_path) -> None:
    """Every Org is listed and a project with no issues is still present."""
    server = FakeSnykServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        outcome, sink = _run(monkeypatch, server, tmp_path)
    finally:
        server.shutdown()
    assert outcome.status == "succeeded"
    orgs = sink.read(outcome.files[0].path).decode()
    assert orgs.count("true") == 4
    projects = sink.read(outcome.files[1].path).decode()
    assert "cli" in projects


def test_org_allow_list(monkeypatch, tmp_path) -> None:
    """Only the allowed Org is fetched, and the others are marked out of scope."""
    server = FakeSnykServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        outcome, sink = _run(monkeypatch, server, tmp_path, SNYK_ORG_IDS=ORGS[1]["id"])
    finally:
        server.shutdown()
    text = sink.read(outcome.files[0].path).decode()
    assert text.count("true") == 1
    assert text.count("false") == 3


def test_one_org_failing_does_not_drop_the_others(monkeypatch, tmp_path) -> None:
    """A 500 for one Org is recorded and the other Orgs are still written."""
    server = FakeSnykServer(fail_org=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        outcome, sink = _run(monkeypatch, server, tmp_path)
    finally:
        server.shutdown()
    assert outcome.status == "failed"
    assert ORGS[0]["id"] in (outcome.error or "")
    projects = sink.read(outcome.files[1].path).decode()
    assert ORGS[1]["id"] in projects
    assert ORGS[0]["id"] not in projects


def test_concurrency_stays_within_the_limit(monkeypatch, tmp_path) -> None:
    """Project fetches for different Orgs do not exceed the worker count."""
    import threading
    import time

    import httpx

    monkeypatch.setenv("SNYK_TOKEN", TOKEN)
    monkeypatch.setenv("SNYK_GROUP_ID", GROUP_ID)
    monkeypatch.setenv("SNYK_API_BASE", "http://snyk.test")
    monkeypatch.setenv("INVENTORY_CONCURRENCY", "2")
    settings = load_settings().settings
    inflight = {"now": 0, "max": 0}
    lock = threading.Lock()
    orgs = [{"id": f"org-{index}", "attributes": {"name": f"Org {index}", "slug": f"org-{index}"}} for index in range(6)]

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/projects"):
            with lock:
                inflight["now"] += 1
                inflight["max"] = max(inflight["max"], inflight["now"])
            time.sleep(0.05)
            with lock:
                inflight["now"] -= 1
        return httpx.Response(200, json={"data": orgs if request.url.path.endswith("/orgs") else [], "links": {}})

    client = build_client(settings, "run", httpx.MockTransport(handler))
    sink = LocalSink(tmp_path)
    outcome = collect_inventory(
        client=client,
        settings=settings,
        writer=RunWriter(sink),
        run_id="run-1",
        started_at=datetime(2026, 11, 6, tzinfo=timezone.utc),
        clock=lambda: 0,
    )
    client.close()
    assert outcome.status == "succeeded"
    assert inflight["max"] == 2
