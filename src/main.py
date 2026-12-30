"""Command-line entry point for Audit Keeper."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

from commands.check_config import run_check
from commands.export import run_export
from commands.verify_manifest import run_verify
from config.errors import ConfigurationError
from config.settings import load_settings


class ExitOneParser(argparse.ArgumentParser):
    """Argument parser that uses exit code 1 for usage errors.

    Exit code 2 is reserved for an export that finished with a failed collector.
    """

    def error(self, message: str) -> None:
        """Print usage and exit 1.

        Args:
            message: The argparse error message.
        """
        self.print_usage(sys.stderr)
        self.exit(1, f"{self.prog}: error: {message}\n")


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser.

    Returns:
        A parser with the export, verify-manifest and check-config commands.
    """
    parser = ExitOneParser(description="Collect point-in-time Snyk application-security evidence.")
    parser.add_argument("--config", help="YAML settings file. The default file is optional.")
    parser.add_argument("--log-level", help="Override LOG_LEVEL.")
    subparsers = parser.add_subparsers(dest="command", required=True)

    export = subparsers.add_parser("export", help="Export evidence for one Group.")
    export.add_argument("--collectors", default="issues,audit-logs,inventory,ignores")
    export.add_argument("--dry-run", action="store_true")
    export.add_argument("--split-by-org", action="store_true")
    export.add_argument("--out", help="Override the output directory.")
    export.add_argument("--run-id", help="Run id override, for tests.")
    export.set_defaults(handler=_export)

    verify = subparsers.add_parser("verify-manifest", help="Recompute manifest hashes.")
    verify.add_argument("path")
    verify.add_argument("--root", help="Directory the manifest paths are relative to.")
    verify.set_defaults(handler=_verify)

    check = subparsers.add_parser("check-config", help="Validate configuration.")
    check.add_argument("--offline", action="store_true")
    check.set_defaults(handler=_check)
    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments and run the selected command.

    Args:
        argv: Arguments to parse. Defaults to the process arguments.

    Returns:
        Process exit code. ``0`` is success, ``2`` is an incomplete export,
        and ``1`` is a configuration or fatal error.
    """
    parser = build_parser()
    try:
        args = parser.parse_args(argv)
        return int(args.handler(args))
    except ConfigurationError as exc:
        print(exc, file=sys.stderr)
        return 1
    except NotImplementedError as exc:
        print(exc, file=sys.stderr)
        return 1
    except Exception as exc:
        print(f"fatal: {exc}", file=sys.stderr)
        return 1


def _export(args: Any) -> int:
    return run_export(args, _load(args))


def _verify(args: Any) -> int:
    return run_verify(args)


def _check(args: Any) -> int:
    return run_check(args, _load(args))


def _load(args: Any) -> Any:
    cli: dict[str, Any] = {}
    if getattr(args, "log_level", None):
        cli["log_level"] = args.log_level
    if getattr(args, "out", None):
        cli["output_dir"] = args.out
    yaml = Path(args.config) if args.config else Path("config/audit_keeper.yaml")
    return load_settings(cli=cli, env_file=_env_file(), yaml_file=yaml, yaml_required=bool(args.config))


def _env_file() -> Path | None:
    path = Path(".env")
    return path if path.exists() else None


if __name__ == "__main__":
    raise SystemExit(main())
