"""The ``check-config`` command."""

from __future__ import annotations

import sys
from typing import Any, TextIO

from config.settings import LoadedSettings
from snyk.errors import SnykError


def run_check(args: Any, loaded: LoadedSettings, stdout: TextIO | None = None) -> int:
    """Validate settings and, unless offline, call the API self endpoint.

    Args:
        args: Parsed arguments. ``offline`` skips the network call.
        loaded: Validated settings and their sources.
        stdout: Stream for the report. Defaults to standard output.

    Returns:
        0 when the configuration is valid and, if checked, the token was
        accepted. 1 when the token is rejected.
    """
    from commands.export import build_client

    output = stdout or sys.stdout
    settings = loaded.settings
    for field in sorted(loaded.sources):
        source = loaded.sources[field]
        if field == "snyk_token":
            print(f"SNYK_TOKEN=set source={source}", file=output)
            continue
        print(f"{field.upper()}={getattr(settings, field)} source={source}", file=output)
    if args.offline:
        return 0
    client = build_client(settings, "check-config")
    try:
        client.request("GET", "/self")
    except SnykError as exc:
        if exc.status == 401:
            print(
                f"SNYK_TOKEN was rejected for {settings.snyk_api_base}. "
                "The token may be invalid or for a different region.",
                file=sys.stderr,
            )
            return 1
        raise
    finally:
        client.close()
    print(f"token accepted for {settings.snyk_api_base}", file=output)
    return 0
