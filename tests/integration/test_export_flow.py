"""End-to-end export against the local fake Snyk API."""

import json
import threading
from pathlib import Path

from commands.verify_manifest import run_verify
from main import main
from scripts.fake_snyk_api import FakeSnykServer


def _start(**flags):
    server = FakeSnykServer(**flags)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _env(monkeypatch, server, tmp_path, **extra):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("SNYK_TOKEN", "snyk-test-token-do-not-log")
    monkeypatch.setenv("SNYK_GROUP_ID", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    monkeypatch.setenv("SNYK_API_BASE", server.base_url)
    monkeypatch.setenv("OUTPUT_DIR", str(tmp_path / "out"))
    monkeypatch.setenv("STATE_DIR", str(tmp_path / "state"))
    for key, value in extra.items():
        monkeypatch.setenv(key, value)


def _manifest(root: Path) -> tuple[Path, dict]:
    path = next((root / "out").rglob("manifest.json"))
    return path, json.loads(path.read_text(encoding="utf-8"))


def test_export_then_verify(monkeypatch, tmp_path) -> None:
    """A full export verifies, and a changed byte makes verification fail."""
    server = _start()
    try:
        _env(monkeypatch, server, tmp_path)
        assert main(["export", "--run-id", "run-a"]) == 0
        manifest_path, document = _manifest(tmp_path)
        assert document["status"] == "complete"
        assert "snyk-test-token-do-not-log" not in manifest_path.read_text(encoding="utf-8")
        assert run_verify(type("A", (), {"path": manifest_path, "root": tmp_path / "out"})()) == 0
        stored = next((tmp_path / "out").rglob("issues.csv"))
        stored.write_bytes(stored.read_bytes() + b"x")
        assert run_verify(type("A", (), {"path": manifest_path, "root": tmp_path / "out"})()) == 1
    finally:
        server.shutdown()


def test_two_runs_do_not_overwrite(monkeypatch, tmp_path) -> None:
    """Each run writes its own directory."""
    server = _start()
    try:
        _env(monkeypatch, server, tmp_path)
        assert main(["export", "--run-id", "run-a"]) == 0
        assert main(["export", "--run-id", "run-b"]) == 0
        manifests = list((tmp_path / "out").rglob("manifest.json"))
        assert len(manifests) == 2
        assert {path.parent.name for path in manifests} == {"run-a", "run-b"}
    finally:
        server.shutdown()


def test_failed_collector_exits_two(monkeypatch, tmp_path) -> None:
    """Audit-log failure leaves the other files and an incomplete manifest."""
    server = _start(fail_audit=True)
    try:
        _env(monkeypatch, server, tmp_path)
        assert main(["export", "--run-id", "run-c"]) == 2
        _path, document = _manifest(tmp_path)
        assert document["status"] == "incomplete"
        names = {item["name"] for item in document["collectors"]}
        assert names == {"issues", "audit-logs", "inventory"}
        assert any(path.name == "issues.csv" for path in (tmp_path / "out").rglob("issues.csv"))
    finally:
        server.shutdown()


def test_dry_run_makes_no_requests(monkeypatch, tmp_path) -> None:
    """Dry run prints the plan and does not call the API or write files."""
    server = _start()
    try:
        _env(monkeypatch, server, tmp_path)
        assert main(["export", "--dry-run", "--run-id", "planned"]) == 0
        assert server.requests == 0
        assert not (tmp_path / "out").exists()
        assert not (tmp_path / "state").exists()
    finally:
        server.shutdown()


def test_azure_sink_is_not_implemented(monkeypatch, tmp_path, capsys) -> None:
    """Azure validates and then refuses, without calling Snyk."""
    server = _start()
    try:
        _env(
            monkeypatch,
            server,
            tmp_path,
            OUTPUT_SINK="azure",
            AZURE_STORAGE_ACCOUNT_URL="https://example.blob.core.windows.net",
            AZURE_CONTAINER="vault",
        )
        assert main(["export"]) == 1
        assert "not implemented" in capsys.readouterr().err.lower()
        assert server.requests == 0
    finally:
        server.shutdown()


def test_unknown_collector_exits_one(monkeypatch, tmp_path) -> None:
    """An unknown collector name is a configuration error."""
    server = _start()
    try:
        _env(monkeypatch, server, tmp_path)
        assert main(["export", "--collectors", "issues,ignores"]) == 1
    finally:
        server.shutdown()


def test_rejected_token_names_the_region(monkeypatch, tmp_path, capsys) -> None:
    """A 401 from self tells the operator the token was rejected."""
    import httpx

    from commands.check_config import run_check
    from commands.export import build_client
    from config.settings import load_settings

    monkeypatch.setenv("SNYK_TOKEN", "snyk-test-token-do-not-log")
    monkeypatch.setenv("SNYK_GROUP_ID", "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
    monkeypatch.setenv("SNYK_API_BASE", "http://snyk.test")
    loaded = load_settings()

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(401)

    original = build_client

    def factory(settings, run_id, transport=None):
        return original(settings, run_id, httpx.MockTransport(handler))

    import commands.check_config as check_module
    import commands.export as export_module

    export_module.build_client = factory
    check_module.build_client = factory
    try:
        code = run_check(type("A", (), {"offline": False})(), loaded)
        captured = capsys.readouterr()
    finally:
        export_module.build_client = original
        check_module.build_client = original
    assert code == 1
    assert "rejected" in captured.err
    assert "snyk-test-token-do-not-log" not in captured.err


def test_check_config_and_verify_without_token(monkeypatch, tmp_path, capsys) -> None:
    """check-config confirms the token, and verify-manifest needs none."""
    server = _start()
    try:
        _env(monkeypatch, server, tmp_path)
        assert main(["check-config"]) == 0
        assert "token accepted" in capsys.readouterr().out
        monkeypatch.delenv("SNYK_TOKEN")
        monkeypatch.delenv("SNYK_GROUP_ID")
        missing = tmp_path / "missing.json"
        missing.write_text('{"files": []}', encoding="utf-8")
        assert main(["verify-manifest", str(missing), "--root", str(tmp_path)]) == 0
    finally:
        server.shutdown()
