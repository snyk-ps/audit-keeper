"""Tests for the autouse guard that keeps the suite on loopback."""

from __future__ import annotations

import socket

import pytest


def test_external_host_lookup_is_refused() -> None:
    """A name outside loopback fails before any connection is attempted."""
    with pytest.raises(OSError, match="non-loopback"):
        socket.getaddrinfo("api.us.snyk.io", 443)


def test_loopback_lookup_still_works() -> None:
    """The fake server's loopback address resolves normally."""
    results = socket.getaddrinfo("127.0.0.1", 80)
    assert results
