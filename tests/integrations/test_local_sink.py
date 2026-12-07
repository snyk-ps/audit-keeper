"""Tests for the local sink."""

import hashlib
import io

import pytest

from integrations.local_sink import LocalSink, SinkError
from integrations.sink import RunWriter


def test_write_reports_hash_and_size(tmp_path) -> None:
    """The result matches the bytes that were stored."""
    result = LocalSink(tmp_path).write("a/b.csv", b"abc", {})
    assert result.byte_count == 3
    assert result.sha256 == hashlib.sha256(b"abc").hexdigest()
    assert (tmp_path / "a/b.csv").read_bytes() == b"abc"


def test_stream_matches_bytes(tmp_path) -> None:
    """A stream is hashed the same way as the equivalent bytes."""
    payload = b"hello world"
    streamed = LocalSink(tmp_path).write("stream.csv", io.BytesIO(payload), {})
    direct = LocalSink(tmp_path).write("direct.csv", payload, {})
    assert streamed.sha256 == direct.sha256 == hashlib.sha256(payload).hexdigest()


def test_collision_does_not_change_the_file(tmp_path) -> None:
    """A second write fails and leaves the first file untouched."""
    sink = LocalSink(tmp_path)
    sink.write("same.csv", b"first", {})
    with pytest.raises(SinkError, match="overwrite"):
        sink.write("same.csv", b"second", {})
    assert (tmp_path / "same.csv").read_bytes() == b"first"


def test_path_traversal_is_rejected(tmp_path) -> None:
    """Absolute paths and parent segments are refused."""
    sink = LocalSink(tmp_path)
    with pytest.raises(SinkError):
        sink.write("../outside.csv", b"nope", {})
    with pytest.raises(SinkError):
        sink.write("/tmp/outside.csv", b"nope", {})
    assert not (tmp_path.parent / "outside.csv").exists()


def test_manifest_is_last_and_closes_the_run(tmp_path) -> None:
    """Nothing can be written after the manifest, which is the last file."""
    writer = RunWriter(LocalSink(tmp_path))
    writer.write("evidence.csv", b"row", {})
    writer.commit_manifest("manifest.json", b"{}")
    with pytest.raises(RuntimeError, match="committed"):
        writer.write("late.csv", b"nope", {})
    evidence = (tmp_path / "evidence.csv").stat().st_mtime
    manifest = (tmp_path / "manifest.json").stat().st_mtime
    assert manifest >= evidence
