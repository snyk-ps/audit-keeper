"""Tests for the CLI entry point."""

import pytest

from main import build_parser, main


def test_build_parser_describes_the_application() -> None:
    """The top-level parser identifies Audit Keeper."""
    parser = build_parser()
    assert parser.description == "Collect point-in-time Snyk application-security evidence."


def test_main_returns_zero_with_no_args() -> None:
    """A run with no arguments exits successfully."""
    assert main([]) == 0


def test_main_help_exits_zero() -> None:
    """``--help`` prints usage and exits with status 0."""
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0
