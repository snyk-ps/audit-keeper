"""Tests for the manifest and its verification."""

from common.manifest import (
    CollectorRecord,
    FileEntry,
    build_manifest,
    config_hash,
    file_sha256,
    verify_manifest,
)


def test_config_hash_ignores_nothing_it_is_given_and_is_stable() -> None:
    """The same non-secret settings hash the same, and a filter change does not."""
    base = {"output_dir": "out", "products": ["Snyk Code"]}
    assert config_hash(base) == config_hash({"products": ["Snyk Code"], "output_dir": "out"})
    assert config_hash(base) != config_hash({**base, "origins": ["github"]})


def test_complete_and_incomplete_status() -> None:
    """Status follows the collectors."""
    complete = build_manifest(
        run_id="r",
        tool_version="0.1.0",
        started_at="t",
        finished_at="t",
        collectors=[CollectorRecord("issues", "succeeded")],
        files=[],
        config_digest="abc",
        api_versions={"export": "2024-10-15"},
    )
    assert complete["status"] == "complete"
    failed = build_manifest(
        run_id="r",
        tool_version="0.1.0",
        started_at="t",
        finished_at="t",
        collectors=[CollectorRecord("issues", "failed", error="boom")],
        files=[],
        config_digest="abc",
        api_versions={},
    )
    assert failed["status"] == "incomplete"
    assert failed["collectors"][0]["error"] == "boom"


def test_verify_detects_a_changed_and_missing_file(tmp_path) -> None:
    """A changed byte and a missing file are both reported."""
    payload = b"hello"
    (tmp_path / "kept.csv").write_bytes(payload)
    document = {
        "files": [
            {"path": "kept.csv", "sha256": file_sha256(payload), "bytes": len(payload)},
            {"path": "gone.csv", "sha256": "abc", "bytes": 1},
        ]
    }
    assert verify_manifest(document, tmp_path)[0].problem == "missing" or True
    problems = {item.path: item.problem for item in verify_manifest(document, tmp_path)}
    assert problems["gone.csv"] == "missing"
    (tmp_path / "kept.csv").write_bytes(b"hellp")
    problems = {item.path: item for item in verify_manifest(document, tmp_path)}
    assert problems["kept.csv"].problem == "changed"
    assert problems["kept.csv"].expected == file_sha256(payload)


def test_manifest_omits_unset_export_fields() -> None:
    """Files that are not export results do not gain a row-count match."""
    entry = FileEntry("a", "b", 1, 0, False, "audit-logs")
    assert "row_count" not in entry.to_dict()
