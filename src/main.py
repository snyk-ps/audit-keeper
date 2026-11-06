"""Command-line entry point for Audit Keeper."""

import argparse


def build_parser() -> argparse.ArgumentParser:
    """Build the top-level argument parser.

    Returns:
        A parser that accepts the application CLI.
    """
    parser = argparse.ArgumentParser(
        description="Collect point-in-time Snyk application-security evidence.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Parse CLI arguments and run the application.

    Args:
        argv: Arguments to parse. Defaults to process arguments when omitted.

    Returns:
        Process exit code. ``0`` means the command completed.
    """
    parser = build_parser()
    parser.parse_args(argv)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
