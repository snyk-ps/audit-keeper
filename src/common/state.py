"""Mutable local state: audit-log watermarks and the export POST budget."""

from __future__ import annotations

import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path


class StateError(Exception):
    """Raised when a state file cannot be read."""


def _parse_time(value: str) -> datetime:
    """Parse a UTC timestamp stored in a state file."""
    text = value.replace("Z", "+00:00")
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _format_time(value: datetime) -> str:
    """Format a timestamp the way state files store it."""
    return value.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class StateStore:
    """JSON state under a directory, updated by atomic replace.

    Args:
        directory: Directory that holds the state files. It is created on
            first write.
    """

    def __init__(self, directory: Path) -> None:
        self.directory = directory

    def watermark(self, scope: str) -> str | None:
        """Return the stored watermark for ``scope``, if any.

        Args:
            scope: ``group`` or an Org scope name.

        Returns:
            The RFC3339 watermark, or ``None`` when the scope has never
            completed.
        """
        return self._watermarks().get(scope)

    def set_watermark(self, scope: str, value: str) -> None:
        """Advance the watermark for ``scope``.

        Args:
            scope: Scope name.
            value: Exclusive end of the window that was stored.
        """
        current = self._watermarks()
        current[scope] = value
        self._write("watermarks.json", current)

    def export_posts_since(self, now: datetime, window: timedelta) -> list[datetime]:
        """Return export POST timestamps inside the rolling window.

        Args:
            now: End of the window.
            window: How far back to look.

        Returns:
            Timestamps that are still inside the window, oldest first.
        """
        cutoff = now.astimezone(timezone.utc) - window
        kept = [item for item in self._posts() if item > cutoff]
        return sorted(kept)

    def record_export_post(self, when: datetime) -> None:
        """Persist one export POST timestamp and drop expired ones.

        Args:
            when: When the POST was sent.
        """
        moment = when.astimezone(timezone.utc)
        kept = self.export_posts_since(moment, timedelta(hours=1))
        kept.append(moment)
        self._write("export_posts.json", [_format_time(item) for item in kept])

    def _watermarks(self) -> dict[str, str]:
        raw = self._read("watermarks.json", {})
        if not isinstance(raw, dict):
            raise StateError("watermarks.json must be an object")
        return {str(key): str(value) for key, value in raw.items()}

    def _posts(self) -> list[datetime]:
        raw = self._read("export_posts.json", [])
        if not isinstance(raw, list):
            raise StateError("export_posts.json must be a list")
        return [_parse_time(str(item)) for item in raw]

    def _read(self, name: str, default: object) -> object:
        path = self.directory / name
        if not path.exists():
            return default
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            raise StateError(f"{name} is not valid JSON") from exc

    def _write(self, name: str, payload: object) -> None:
        self.directory.mkdir(parents=True, exist_ok=True)
        target = self.directory / name
        temporary = self.directory / f".{name}.tmp"
        temporary.write_text(json.dumps(payload), encoding="utf-8")
        os.replace(temporary, target)
