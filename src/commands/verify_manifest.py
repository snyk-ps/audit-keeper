"""The ``verify-manifest`` command."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, TextIO

from common.manifest import verify_manifest


def run_verify(args: Any, stdout: TextIO | None = None) -> int:
    """Recompute hashes for every file a manifest lists.

    Args:
        args: Parsed arguments with ``path`` and optional ``root``.
        stdout: Stream for the report. Defaults to standard output.

    Returns:
        0 when every file matches, 1 otherwise. No Snyk token is required.
    """
    output = stdout or sys.stdout
    document = json.loads(Path(args.path).read_text(encoding="utf-8"))
    root = Path(args.root) if args.root else Path("./out")
    problems = verify_manifest(document, root)
    if not problems:
        for entry in document.get("files", []):
            print(f"match {entry['path']}", file=output)
        return 0
    by_path = {item.path: item for item in problems}
    for entry in document.get("files", []):
        problem = by_path.get(entry["path"])
        if problem is None:
            print(f"match {entry['path']}", file=output)
        elif problem.problem == "missing":
            print(f"missing {problem.path}", file=output)
        else:
            print(
                f"mismatch {problem.path} expected {problem.expected} actual {problem.actual}",
                file=output,
            )
    return 1
