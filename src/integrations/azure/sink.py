"""Azure Blob Storage output sink."""

from __future__ import annotations

import hashlib
from pathlib import PurePosixPath
from typing import BinaryIO

from integrations.azure.client import AzureBlobClient
from integrations.sink import WriteResult


class _HashingStream:
    """File-like wrapper that computes sha256 and byte count as chunks are read.

    Args:
        stream: Underlying readable binary stream.
    """

    def __init__(self, stream: BinaryIO) -> None:
        self._stream = stream
        self._hasher = hashlib.sha256()
        self.byte_count = 0

    def read(self, size: int = -1) -> bytes:
        """Read up to ``size`` bytes and update the running hash.

        Args:
            size: Maximum bytes to read, or ``-1`` to read until EOF.

        Returns:
            Bytes read from the underlying stream.
        """
        chunk = self._stream.read(size)
        if chunk:
            self._hasher.update(chunk)
            self.byte_count += len(chunk)
        return chunk

    @property
    def sha256(self) -> str:
        """Return the hex-encoded sha256 digest of all bytes read so far."""
        return self._hasher.hexdigest()


class AzureBlobSink:
    """Write evidence files to Azure Blob Storage without overwriting.

    Args:
        account_url: Storage account URL. Must start with ``https://``.
        container: Container name.
        client: Optional pre-configured ``AzureBlobClient`` for testing.

    Raises:
        ValueError: ``account_url`` is not an ``https://`` URL or ``container``
            is empty.
    """

    def __init__(
        self,
        account_url: str,
        container: str,
        *,
        client: AzureBlobClient | None = None,
    ) -> None:
        if client is not None:
            if not account_url.startswith("https://"):
                raise ValueError("AZURE_STORAGE_ACCOUNT_URL must be an https URL")
            if not container:
                raise ValueError("AZURE_CONTAINER is missing")
            self.account_url = account_url
            self.container = container
            self._client = client
        else:
            self._client = AzureBlobClient(account_url, container)
            self.account_url = self._client.account_url
            self.container = self._client.container

    def write(
        self,
        path: str,
        data: bytes | BinaryIO,
        metadata: dict[str, str],
    ) -> WriteResult:
        """Upload ``path`` to Azure Blob Storage without overwriting.

        Args:
            path: Relative blob path. Absolute paths and ``..`` are rejected.
            data: Bytes or a readable binary stream.
            metadata: Non-secret metadata to attach to the blob.

        Returns:
            The stored path, sha256 digest, and byte count.

        Raises:
            ValueError: ``path`` is absolute or escapes via ``..``.
            FileExistsError: A blob already exists at ``path``.
        """
        blob_name = self._validate_path(path)
        if isinstance(data, (bytes, bytearray)):
            raw = bytes(data)
            digest = hashlib.sha256(raw).hexdigest()
            byte_count = len(raw)
            blob_metadata = {**metadata, "sha256": digest}
            self._client.upload_blob(blob_name, raw, metadata=blob_metadata)
            return WriteResult(path=path, sha256=digest, byte_count=byte_count)

        hashing_stream = _HashingStream(data)
        self._client.upload_blob(blob_name, hashing_stream)
        digest = hashing_stream.sha256
        blob_metadata = {**metadata, "sha256": digest}
        self._client.set_metadata(blob_name, blob_metadata)
        return WriteResult(path=path, sha256=digest, byte_count=hashing_stream.byte_count)

    def exists(self, path: str) -> bool:
        """Return whether ``path`` already exists in the blob container.

        Args:
            path: Relative blob path. Absolute paths and ``..`` are rejected.

        Returns:
            True when the blob exists.

        Raises:
            ValueError: ``path`` is absolute or escapes via ``..``.
        """
        blob_name = self._validate_path(path)
        return self._client.exists(blob_name)

    def read(self, path: str) -> bytes:
        """Read a blob previously stored by this sink.

        Args:
            path: Relative blob path. Absolute paths and ``..`` are rejected.

        Returns:
            The stored bytes.

        Raises:
            ValueError: ``path`` is absolute or escapes via ``..``.
        """
        blob_name = self._validate_path(path)
        return self._client.download_blob(blob_name)

    @staticmethod
    def _validate_path(path: str) -> str:
        """Validate and normalize a relative POSIX blob path."""
        if not path or path.startswith("/") or path.startswith("\\"):
            raise ValueError(f"blob path must be relative: {path}")
        posix = PurePosixPath(path.replace("\\", "/"))
        if posix.is_absolute() or ".." in posix.parts:
            raise ValueError(f"blob path escapes container root: {path}")
        return posix.as_posix()
