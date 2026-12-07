"""Output sink interface.

Collectors write only through a sink. The manifest context writes the
manifest last and then refuses further writes for the run.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import BinaryIO, Protocol


@dataclass(frozen=True)
class WriteResult:
    """Integrity data computed while a file was written."""

    path: str
    sha256: str
    byte_count: int


class OutputSink(Protocol):
    """Somewhere a run can store evidence files."""

    def write(
        self,
        path: str,
        data: bytes | BinaryIO,
        metadata: dict[str, str],
    ) -> WriteResult:
        """Store one file.

        Args:
            path: Relative path.
            data: Bytes, or a binary stream read until EOF.
            metadata: Non-secret metadata for the storage backend.

        Returns:
            The path, sha256 and byte count of what was stored.
        """

    def exists(self, path: str) -> bool:
        """Return whether ``path`` is already stored.

        Args:
            path: Relative path.

        Returns:
            True when the path is occupied.
        """


class RunWriter:
    """A sink wrapper that commits the manifest last.

    Args:
        sink: The destination for this run.
    """

    def __init__(self, sink: OutputSink) -> None:
        self.sink = sink
        self.committed = False

    def write(
        self,
        path: str,
        data: bytes | BinaryIO,
        metadata: dict[str, str] | None = None,
    ) -> WriteResult:
        """Write one evidence file.

        Args:
            path: Relative path.
            data: File contents.
            metadata: Optional metadata.

        Returns:
            The write result.

        Raises:
            RuntimeError: The manifest for this run is already committed.
        """
        if self.committed:
            raise RuntimeError("manifest already committed")
        return self.sink.write(path, data, metadata or {})

    def commit_manifest(self, path: str, data: bytes) -> WriteResult:
        """Write the manifest and close the run.

        Args:
            path: Manifest path.
            data: Manifest bytes.

        Returns:
            The write result.
        """
        result = self.write(path, data, {})
        self.committed = True
        return result
