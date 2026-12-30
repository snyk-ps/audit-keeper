"""Run manifest content, config hash, and verification."""

from __future__ import annotations

import hashlib
import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any


@dataclass
class FileEntry:
    """One file recorded in a run manifest."""

    path: str
    sha256: str
    bytes: int
    rows: int | None
    derived: bool
    collector: str
    row_count: int | None = None
    row_count_match: bool | None = None
    source_path: str | None = None
    source_sha256: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON object for this file.

        Returns:
            The entry. Optional export fields are omitted when unset.
        """
        payload = asdict(self)
        if self.row_count is None:
            payload.pop("row_count")
        if self.row_count_match is None:
            payload.pop("row_count_match")
        if self.source_path is None:
            payload.pop("source_path")
        if self.source_sha256 is None:
            payload.pop("source_sha256")
        return payload


@dataclass
class CollectorRecord:
    """The outcome of one collector."""

    name: str
    status: str
    error: str | None = None
    window: dict[str, str] | None = None
    extras: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        """Return the JSON object for this collector.

        Returns:
            The collector record without empty optional fields.
        """
        payload: dict[str, Any] = {"name": self.name, "status": self.status}
        if self.error:
            payload["error"] = self.error
        if self.window:
            payload["window"] = self.window
        if self.extras:
            payload["extras"] = self.extras
        if self.warnings:
            payload["warnings"] = self.warnings
        return payload


@dataclass
class Mismatch:
    """One file that does not match its manifest entry."""

    path: str
    problem: str
    expected: str | None = None
    actual: str | None = None


def config_hash(non_secret: dict[str, Any]) -> str:
    """Hash the non-secret settings that affect what is collected.

    Args:
        non_secret: Settings with secrets already removed.

    Returns:
        A hex sha256 of the canonical JSON form.
    """
    encoded = json.dumps(non_secret, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def build_manifest(
    *,
    run_id: str,
    tool_version: str,
    started_at: str,
    finished_at: str,
    collectors: list[CollectorRecord],
    files: list[FileEntry],
    config_digest: str,
    api_versions: dict[str, str],
) -> dict[str, Any]:
    """Build the manifest document.

    Args:
        run_id: Run identifier.
        tool_version: Contents of the VERSION file.
        started_at: UTC start time.
        finished_at: UTC finish time.
        collectors: Collector outcomes.
        files: Files written during the run.
        config_digest: Hash from :func:`config_hash`.
        api_versions: Versions used for each endpoint.

    Returns:
        A JSON-ready document. ``status`` is ``complete`` only when every
        collector succeeded.
    """
    failed = any(item.status != "succeeded" for item in collectors)
    return {
        "run_id": run_id,
        "tool_version": tool_version,
        "started_at": started_at,
        "finished_at": finished_at,
        "status": "incomplete" if failed else "complete",
        "collectors": [item.to_dict() for item in collectors],
        "config_hash": config_digest,
        "api_versions": api_versions,
        "files": [item.to_dict() for item in files],
    }


def file_sha256(payload: bytes) -> str:
    """Return the hex sha256 of ``payload``.

    Args:
        payload: Bytes to hash.

    Returns:
        The hex digest.
    """
    return hashlib.sha256(payload).hexdigest()


def verify_manifest(document: dict[str, Any], root: Path) -> list[Mismatch]:
    """Recompute sha256 and size for every file the manifest lists.

    Args:
        document: A manifest document.
        root: Directory that stored the files.

    Returns:
        One mismatch per missing or changed file. Empty means the run matches.
    """
    problems: list[Mismatch] = []
    for entry in document.get("files", []):
        relative = str(entry["path"])
        path = root / relative
        if not path.is_file():
            problems.append(Mismatch(relative, "missing"))
            continue
        payload = path.read_bytes()
        digest = file_sha256(payload)
        if digest != entry["sha256"] or len(payload) != entry["bytes"]:
            problems.append(
                Mismatch(relative, "changed", expected=str(entry["sha256"]), actual=digest)
            )
    return problems
