"""Tests for V1 ignores and REST Org policies API wrappers."""

import httpx
import pytest

from snyk.client import SnykClient
from snyk.ignores_api import (
    ConsistentIgnoresDisabledError,
    fetch_project_ignores,
    iter_org_ignore_policies,
)


def _client(handler) -> SnykClient:
    return SnykClient(
        api_base="http://snyk.test",
        token="snyk-test-token",
        versions={"policies": "2024-10-15", "export": "2024-10-15"},
        run_id="run-1",
        transport=httpx.MockTransport(handler),
    )


def test_fetch_project_ignores_uses_v1_and_accept_json() -> None:
    """V1 ignores calls /v1 without a REST version param and sends Accept: application/json."""
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(200, json={"SNYK-1": [{"*": {"reason": "test"}}]})

    client = _client(handler)
    try:
        raw, parsed = fetch_project_ignores(client, "org-1", "proj-1")
    finally:
        client.close()
    assert len(seen) == 1
    assert seen[0].url.path == "/v1/org/org-1/project/proj-1/ignores"
    assert "version" not in seen[0].url.params
    assert seen[0].headers["Accept"] == "application/json"
    assert raw and "SNYK-1" in parsed


def test_iter_org_ignore_policies_raises_disabled_on_404() -> None:
    """HTTP 404 from /orgs/{id}/policies raises ConsistentIgnoresDisabledError."""
    client = _client(lambda _req: httpx.Response(404, json={"errors": [{"detail": "disabled"}]}))
    try:
        with pytest.raises(ConsistentIgnoresDisabledError):
            list(iter_org_ignore_policies(client, "org-1"))
    finally:
        client.close()
