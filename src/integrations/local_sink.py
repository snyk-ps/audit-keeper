"""Local filesystem sink that never overwrites."""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import BinaryIO

from integrations.sink import WriteResult


class SinkError(Exception):
    """A local write was refused."""


class LocalSink:
    """Write files under a root directory using exclusive create.

    Args:
        root: Directory that contains every stored path.
    """

    def __init__(self, root: Path) -> None:
        self.root = root

    def write(
        self,
        path: str,
        data: bytes | BinaryIO,
        metadata: dict[str, str],
    ) -> WriteResult:
        """Create ``path`` and fail if it already exists.

        Args:
            path: Relative path. Absolute paths and ``..`` are rejected.
            data: Bytes or a binary stream.
            metadata: Accepted for the interface and not stored locally.

        Returns:
            Path, sha256 and byte count.

        Raises:
            SinkError: The path escapes the root or the file already exists.
        """
        del metadata
        target = self._resolve(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        hasher = hashlib.sha256()
        total = 0
        try:
            handle = target.open("xb")
        except FileExistsError as exc:
            raise SinkError(f"refusing to overwrite {path}") from exc
        with handle:
            if isinstance(data, (bytes, bytearray)):
                handle.write(data)
                hasher.update(data)
                total = len(data)
            else:
                while True:
                    chunk = data.read(64 * 1024)
                    if not chunk:
                        break
                    handle.write(chunk)
                    hasher.update(chunk)
                    total += len(chunk)
            handle.flush()
            os.fsync(handle.fileno())
        return WriteResult(path=path, sha256=hasher.hexdigest(), byte_count=total)

    def exists(self, path: str) -> bool:
        """Return whether ``path`` is already a file under the root.

        Args:
            path: Relative path.

        Returns:
            True when the file exists.
        """
        return self._resolve(path).is_file()

    def read(self, path: str) -> bytes:
        """Read a file this sink stored.

        Args:
            path: Relative path.

        Returns:
            The stored bytes.
        """
        return self._resolve(path).read_bytes()

    def _resolve(self, path: str) -> Path:
        relative = Path(path)
        if relative.is_absolute() or ".." in relative.parts:
            raise SinkError(f"path escapes the output directory: {path}")
        root = self.root.resolve()
        target = (root / relative).resolve()
        if not target.is_relative_to(root):
            raise SinkError(f"path escapes the output directory: {path}")
        return target
