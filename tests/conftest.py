"""Shared fixtures."""

from __future__ import annotations

import os
import socket
import threading

import pytest

from scripts.fake_snyk_api import GROUP_ID, FakeSnykServer

LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})

_PREFIXES = (
    "SNYK_",
    "OUTPUT_",
    "STATE_",
    "AZURE_",
    "LOG_LEVEL",
    "HTTP_",
    "COLLECTOR_",
    "EXPORT_",
    "AUDIT_",
    "INVENTORY_",
)


@pytest.fixture(autouse=True)
def _clear_app_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep developer environment variables out of the suite."""
    for key in list(os.environ):
        if key.startswith(_PREFIXES):
            monkeypatch.delenv(key, raising=False)


@pytest.fixture(autouse=True)
def _block_external_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Fail any name lookup or connection to a host other than loopback.

    The suite must never reach Snyk or any other external service. Tests that
    use the fake server connect to 127.0.0.1, which stays allowed.

    Args:
        monkeypatch: Pytest fixture used to replace ``socket.getaddrinfo``.
    """
    real_getaddrinfo = socket.getaddrinfo

    def guarded(host, *args, **kwargs):  # type: ignore[no-untyped-def]
        if host is None or str(host) not in LOOPBACK_HOSTS:
            raise OSError(f"test attempted a non-loopback connection to {host!r}")
        return real_getaddrinfo(host, *args, **kwargs)

    monkeypatch.setattr(socket, "getaddrinfo", guarded)


@pytest.fixture
def fake_server():
    """Start a healthy fake Snyk API on a free local port."""
    server = FakeSnykServer()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()


@pytest.fixture
def group_id() -> str:
    """Return the fabricated Group id."""
    return GROUP_ID
