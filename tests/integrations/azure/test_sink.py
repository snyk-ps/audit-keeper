"""Tests for AzureBlobSink."""

from __future__ import annotations

import hashlib
import io
from typing import BinaryIO

import pytest

from integrations.azure.sink import AzureBlobSink


class _FakeBlobClient:
    """In-memory stand-in for AzureBlobClient."""

    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}
        self.metadata: dict[str, dict[str, str]] = {}

    def upload_blob(
        self,
        blob_name: str,
        data: bytes | BinaryIO,
        *,
        metadata: dict[str, str] | None = None,
    ) -> None:
        if blob_name in self.blobs:
            raise FileExistsError(f"refusing to overwrite existing blob: {blob_name}")
        if isinstance(data, (bytes, bytearray)):
            self.blobs[blob_name] = bytes(data)
        else:
            chunks: list[bytes] = []
            while True:
                chunk = data.read(16)
                if not chunk:
                    break
                chunks.append(chunk)
            self.blobs[blob_name] = b"".join(chunks)
        if metadata:
            self.metadata[blob_name] = dict(metadata)

    def set_metadata(self, blob_name: str, metadata: dict[str, str]) -> None:
        self.metadata[blob_name] = dict(metadata)

    def exists(self, blob_name: str) -> bool:
        return blob_name in self.blobs

    def download_blob(self, blob_name: str) -> bytes:
        return self.blobs[blob_name]


def test_sink_validates_settings() -> None:
    """Invalid URL or empty container raises ValueError."""
    fake = _FakeBlobClient()
    with pytest.raises(ValueError, match="AZURE_STORAGE_ACCOUNT_URL"):
        AzureBlobSink("http://example", "vault", client=fake)  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="AZURE_CONTAINER"):
        AzureBlobSink("https://example.blob.core.windows.net", "", client=fake)  # type: ignore[arg-type]


def test_sink_writes_bytes_with_sha256_and_metadata() -> None:
    """Bytes upload records sha256, byte count, and caller metadata."""
    fake = _FakeBlobClient()
    sink = AzureBlobSink("https://example.blob.core.windows.net", "vault", client=fake)  # type: ignore[arg-type]
    payload = b"id,severity\n1,high\n"
    expected_sha = hashlib.sha256(payload).hexdigest()

    result = sink.write("code/group/2026/11/06/run1/issues.csv", payload, {"run_id": "run1"})

    assert result.path == "code/group/2026/11/06/run1/issues.csv"
    assert result.byte_count == len(payload)
    assert result.sha256 == expected_sha
    assert fake.blobs["code/group/2026/11/06/run1/issues.csv"] == payload
    assert fake.metadata["code/group/2026/11/06/run1/issues.csv"] == {
        "run_id": "run1",
        "sha256": expected_sha,
    }
    assert sink.exists("code/group/2026/11/06/run1/issues.csv") is True
    assert sink.exists("code/group/2026/11/06/run1/missing.csv") is False
    assert sink.read("code/group/2026/11/06/run1/issues.csv") == payload


def test_sink_streams_binary_io_and_computes_same_sha256() -> None:
    """Streaming upload computes sha256 incrementally and sets blob metadata."""
    fake = _FakeBlobClient()
    sink = AzureBlobSink("https://example.blob.core.windows.net", "vault", client=fake)  # type: ignore[arg-type]
    payload = b"0123456789abcdef" * 8
    expected_sha = hashlib.sha256(payload).hexdigest()

    result = sink.write("inventory/2026/11/06/run1/orgs.csv", io.BytesIO(payload), {"run_id": "run1"})

    assert result.byte_count == len(payload)
    assert result.sha256 == expected_sha
    assert fake.blobs["inventory/2026/11/06/run1/orgs.csv"] == payload
    assert fake.metadata["inventory/2026/11/06/run1/orgs.csv"] == {
        "run_id": "run1",
        "sha256": expected_sha,
    }


def test_sink_refuses_overwrite_on_collision() -> None:
    """Writing twice to the same path raises FileExistsError."""
    fake = _FakeBlobClient()
    sink = AzureBlobSink("https://example.blob.core.windows.net", "vault", client=fake)  # type: ignore[arg-type]
    sink.write("a/file.csv", b"first", {})
    with pytest.raises(FileExistsError):
        sink.write("a/file.csv", b"second", {})
    assert fake.blobs["a/file.csv"] == b"first"


@pytest.mark.parametrize("bad_path", ["/abs/path.csv", "../escape.csv", "a/../../escape.csv", ""])
def test_sink_rejects_traversal_and_absolute_paths(bad_path: str) -> None:
    """Absolute paths and .. segments are rejected before calling Azure."""
    fake = _FakeBlobClient()
    sink = AzureBlobSink("https://example.blob.core.windows.net", "vault", client=fake)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        sink.write(bad_path, b"data", {})
    with pytest.raises(ValueError):
        sink.exists(bad_path)
