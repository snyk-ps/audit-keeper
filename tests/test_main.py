"""Tests for the CLI entry point."""

import pytest

from main import build_parser, main


def test_build_parser_describes_the_application() -> None:
    """The top-level parser identifies Audit Keeper."""
    parser = build_parser()
    assert parser.description == "Collect point-in-time Snyk application-security evidence."


def test_main_without_a_command_exits_one() -> None:
    """No subcommand is a usage error, and usage errors exit 1."""
    with pytest.raises(SystemExit) as exc_info:
        main([])
    assert exc_info.value.code == 1


def test_main_help_exits_zero() -> None:
    """``--help`` prints usage and exits with status 0."""
    with pytest.raises(SystemExit) as exc_info:
        main(["--help"])
    assert exc_info.value.code == 0


def test_unknown_flag_exits_one() -> None:
    """Invalid arguments exit 1 so that 2 stays reserved for an incomplete run."""
    with pytest.raises(SystemExit) as exc_info:
        main(["export", "--no-such-flag"])
    assert exc_info.value.code == 1
