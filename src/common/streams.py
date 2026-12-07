"""Read an iterator of chunks as a binary file."""

from __future__ import annotations

import io
from collections.abc import Iterator


class ChunkReader(io.RawIOBase):
    """A binary reader over an iterator of byte chunks.

    Args:
        chunks: Chunks in order. The iterator is consumed as the reader is read.
    """

    def __init__(self, chunks: Iterator[bytes]) -> None:
        self._chunks = chunks
        self._buffer = b""
        self._done = False

    def readable(self) -> bool:
        """Return whether the reader can be read.

        Returns:
            Always true.
        """
        return True

    def read(self, size: int = -1) -> bytes:
        """Read up to ``size`` bytes.

        Args:
            size: Maximum bytes. Negative reads the rest.

        Returns:
            The next bytes, or empty at EOF.
        """
        if size is None or size < 0:
            rest = [self._buffer]
            self._buffer = b""
            rest.extend(self._chunks)
            self._done = True
            return b"".join(rest)
        while not self._done and len(self._buffer) < size:
            try:
                self._buffer += next(self._chunks)
            except StopIteration:
                self._done = True
        taken, self._buffer = self._buffer[:size], self._buffer[size:]
        return taken
