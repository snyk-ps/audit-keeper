"""Tests for the issues collector."""

import time
from datetime import datetime, timedelta, timezone

import httpx
import pytest

from commands.export import build_client
from common.state import StateStore
from config.settings import load_settings
from integrations.local_sink import LocalSink
from integrations.sink import RunWriter
from scripts.fake_snyk_api import GROUP_ID
from snyk.collectors.issues import collect_issues, reserve_export_post
from snyk.errors import BudgetExceeded

TOKEN = "snyk-test-token-do-not-log"


def _settings(monkeypatch, server, **extra):
    monkeypatch.setenv("SNYK_TOKEN", TOKEN)
    monkeypatch.setenv("SNYK_GROUP_ID", GROUP_ID)
    monkeypatch.setenv("SNYK_API_BASE", server.base_url)
    for key, value in extra.items():
        monkeypatch.setenv(key, value)
    return load_settings().settings


def _run(settings, tmp_path, **kwargs):
    client = build_client(settings, "run-1")
    sink = LocalSink(tmp_path)
    try:
        return collect_issues(
            client=client,
            settings=settings,
            writer=RunWriter(sink),
            read_stored=sink.read,
            reserve_post=lambda when: reserve_export_post(StateStore(tmp_path / "state"), settings, when),
            run_id="run-1",
            started_at=datetime(2026, 11, 6, 14, tzinfo=timezone.utc),
            split_by_org=kwargs.get("split_by_org", False),
            sleeper=lambda _seconds: None,
            clock=time.monotonic,
        )
    finally:
        client.close()


def test_happy_path(monkeypatch, fake_server, tmp_path) -> None:
    """Two products are stored unmodified and the row count matches."""
    outcome = _run(_settings(monkeypatch, fake_server), tmp_path)
    assert outcome.status == "succeeded"
    originals = [item for item in outcome.files if not item.derived]
    assert len(originals) == 2
    assert all(item.row_count_match for item in originals)
    assert all(item.rows == 300 for item in originals)


def test_errored_job_is_retried(monkeypatch, tmp_path) -> None:
    """An ERRORED job is started once more and can then succeed."""
    from scripts.fake_snyk_api import FakeSnykServer
    import threading

    server = FakeSnykServer(error_first=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        outcome = _run(_settings(monkeypatch, server, SNYK_PRODUCTS="Snyk Code"), tmp_path)
    finally:
        server.shutdown()
    assert outcome.status == "succeeded"
    assert len(server.exports) == 2


def test_second_error_fails_the_product(monkeypatch, tmp_path) -> None:
    """Two error statuses fail that product."""
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if request.method == "POST":
            return httpx.Response(202, json={"data": {"id": f"job-{calls['n']}", "type": "resource"}})
        return httpx.Response(200, json={"data": {"attributes": {"status": "ERROR"}}})

    settings = _settings(monkeypatch, type("S", (), {"base_url": "http://snyk.test"})(), SNYK_PRODUCTS="Snyk Code")
    client = build_client(settings, "run", httpx.MockTransport(handler))
    sink = LocalSink(tmp_path)
    outcome = collect_issues(
        client=client,
        settings=settings,
        writer=RunWriter(sink),
        read_stored=sink.read,
        reserve_post=lambda when: None,
        run_id="run-1",
        started_at=datetime(2026, 11, 6, tzinfo=timezone.utc),
        split_by_org=False,
        sleeper=lambda _seconds: None,
        clock=time.monotonic,
    )
    client.close()
    assert outcome.status == "failed"
    assert "ERROR" in (outcome.error or "")


def test_row_count_mismatch_keeps_the_file(monkeypatch, tmp_path) -> None:
    """A mismatched row count fails the collector and keeps the CSV."""
    from scripts.fake_snyk_api import FakeSnykServer
    import threading

    server = FakeSnykServer(row_count_mismatch=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        outcome = _run(_settings(monkeypatch, server, SNYK_PRODUCTS="Snyk Code"), tmp_path)
    finally:
        server.shutdown()
    assert outcome.status == "failed"
    assert outcome.files[0].row_count_match is False
    assert outcome.files[0].rows == 300


def test_budget_refuses_a_post(tmp_path, monkeypatch) -> None:
    """The 21st POST in an hour is refused and names the next allowed time."""
    monkeypatch.setenv("SNYK_TOKEN", TOKEN)
    monkeypatch.setenv("SNYK_GROUP_ID", GROUP_ID)
    settings = load_settings().settings
    state = StateStore(tmp_path)
    now = datetime(2026, 11, 6, 14, tzinfo=timezone.utc)
    for minute in range(20):
        state.record_export_post(now - timedelta(minutes=minute))
    with pytest.raises(BudgetExceeded, match="next POST allowed at"):
        reserve_export_post(state, settings, now)


def test_poll_timeout_fails_the_product(monkeypatch, tmp_path) -> None:
    """A job that never finishes fails once the poll timeout elapses."""
    clock = {"now": 0.0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(202, json={"data": {"id": "job-1", "type": "resource"}})
        return httpx.Response(200, json={"data": {"attributes": {"status": "PENDING"}}})

    def sleep(seconds: float) -> None:
        clock["now"] += seconds

    settings = _settings(
        monkeypatch,
        type("S", (), {"base_url": "http://snyk.test"})(),
        SNYK_PRODUCTS="Snyk Code",
        EXPORT_POLL_TIMEOUT_SECONDS="10",
        EXPORT_POLL_INTERVAL_SECONDS="5",
    )
    client = build_client(settings, "run", httpx.MockTransport(handler))
    sink = LocalSink(tmp_path)
    outcome = collect_issues(
        client=client,
        settings=settings,
        writer=RunWriter(sink),
        read_stored=sink.read,
        reserve_post=lambda when: None,
        run_id="run-1",
        started_at=datetime(2026, 11, 6, tzinfo=timezone.utc),
        split_by_org=False,
        sleeper=sleep,
        clock=lambda: clock["now"],
    )
    client.close()
    assert outcome.status == "failed"
    assert "did not finish" in (outcome.error or "")


def test_multi_file_results_are_all_stored(monkeypatch, tmp_path) -> None:
    """Each file in results[] is stored as its own part."""
    from scripts.fake_snyk_api import FakeSnykServer
    import threading

    server = FakeSnykServer(multi_file=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        outcome = _run(_settings(monkeypatch, server, SNYK_PRODUCTS="Snyk Code"), tmp_path)
    finally:
        server.shutdown()
    originals = [item for item in outcome.files if not item.derived]
    assert outcome.status == "succeeded"
    assert len(originals) == 3
    assert sum(item.rows or 0 for item in originals) == 300
    assert all("issues.part-" in item.path for item in originals)


def test_split_conserves_rows(monkeypatch, fake_server, tmp_path) -> None:
    """Derived Org files add up to the original, including a multi-line field."""
    outcome = _run(_settings(monkeypatch, fake_server, SNYK_PRODUCTS="Snyk Code"), tmp_path, split_by_org=True)
    assert outcome.status == "succeeded"
    check = outcome.extras["split_conservation"][0]
    assert check["matched"] is True
    assert check["original_rows"] == 300
    derived = [item for item in outcome.files if item.derived]
    assert sum(item.rows or 0 for item in derived) == 300


def test_303_poll_completion_proceeds_to_result_without_retry(monkeypatch, tmp_path) -> None:
    """A 200 PENDING followed by 303 empty body finishes cleanly without consuming a retry."""
    posts = 0
    polls = 0
    result_fetched = False

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal posts, polls, result_fetched
        if request.method == "POST" and request.url.path.endswith("/export"):
            posts += 1
            return httpx.Response(202, json={"data": {"id": "job-303", "type": "resource"}})
        if "/jobs/export/" in request.url.path:
            polls += 1
            if polls == 1:
                return httpx.Response(200, json={"data": {"attributes": {"status": "PENDING"}}})
            return httpx.Response(
                303,
                headers={"Location": "http://redirect.example/untouched"},
                content=b"",
            )
        if "/export/job-303" in request.url.path:
            result_fetched = True
            return httpx.Response(
                200,
                json={
                    "data": {
                        "attributes": {
                            "status": "FINISHED",
                            "row_count": 1,
                            "results": [{"url": "http://snyk.test/files/job-303/1"}],
                        }
                    }
                },
            )
        if request.url.path == "/files/job-303/1":
            return httpx.Response(200, content=b"PROBLEM_ID\nSNYK-1\n")
        raise AssertionError(f"unexpected request: {request.method} {request.url}")

    settings = _settings(monkeypatch, type("S", (), {"base_url": "http://snyk.test"})(), SNYK_PRODUCTS="Snyk Code")
    client = build_client(settings, "run", httpx.MockTransport(handler))
    sink = LocalSink(tmp_path)
    outcome = collect_issues(
        client=client,
        settings=settings,
        writer=RunWriter(sink),
        read_stored=sink.read,
        reserve_post=lambda when: None,
        run_id="run-1",
        started_at=datetime(2026, 11, 6, tzinfo=timezone.utc),
        split_by_org=False,
        sleeper=lambda _seconds: None,
        clock=time.monotonic,
    )
    client.close()
    assert outcome.status == "succeeded"
    assert posts == 1
    assert polls == 2
    assert result_fetched is True
    assert outcome.files[0].rows == 1


def test_malformed_200_poll_body_fails_cleanly(monkeypatch, tmp_path) -> None:
    """A 200 poll response with invalid JSON fails the product without echoing body or token."""

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            return httpx.Response(202, json={"data": {"id": "job-bad", "type": "resource"}})
        return httpx.Response(200, content=b"raw-secret-body")

    settings = _settings(monkeypatch, type("S", (), {"base_url": "http://snyk.test"})(), SNYK_PRODUCTS="Snyk Code")
    client = build_client(settings, "run", httpx.MockTransport(handler))
    sink = LocalSink(tmp_path)
    outcome = collect_issues(
        client=client,
        settings=settings,
        writer=RunWriter(sink),
        read_stored=sink.read,
        reserve_post=lambda when: None,
        run_id="run-1",
        started_at=datetime(2026, 11, 6, tzinfo=timezone.utc),
        split_by_org=False,
        sleeper=lambda _seconds: None,
        clock=time.monotonic,
    )
    client.close()
    assert outcome.status == "failed"
    assert "not valid JSON" in (outcome.error or "")
    assert "raw-secret-body" not in (outcome.error or "")
    assert TOKEN not in (outcome.error or "")
