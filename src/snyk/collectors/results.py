"""The outcome a collector returns to the command layer."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from common.manifest import FileEntry


@dataclass
class CollectorOutcome:
    """One collector's status, window, files and extra manifest data."""

    name: str
    status: str
    error: str | None = None
    window: dict[str, str] | None = None
    files: list[FileEntry] = field(default_factory=list)
    extras: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)
