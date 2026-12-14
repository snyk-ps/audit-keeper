"""Tests for Export request filters and job status polling."""

import httpx
import pytest

from snyk.client import SnykClient
from snyk.errors import ResultShapeError
from snyk.export_api import build_filters, export_status


def _client(handler) -> SnykClient:
    return SnykClient(
        api_base="http://snyk.test",
        token="snyk-secret-token-value",
        versions={"export": "2024-10-15"},
        run_id="run-1",
        transport=httpx.MockTransport(handler),
    )


def test_optional_filters_are_omitted_when_empty() -> None:
    """Empty origin, status and Org lists are not sent."""
    filters = build_filters(
        product="Snyk Code",
        introduced_from="2015-01-01",
        origins=[],
        statuses=[],
        org_ids=[],
    )
    assert filters == {
        "product_name": ["Snyk Code"],
        "introduced": {"from": "2015-01-01T00:00:00Z"},
    }


def test_optional_filters_are_included_when_set() -> None:
    """Configured origins and Orgs are copied into the filters."""
    filters = build_filters(
        product="Snyk Open Source",
        introduced_from="2015-01-01T00:00:00Z",
        origins=["github", "azure-repos"],
        statuses=["Open"],
        org_ids=["o1", "o2"],
    )
    assert filters["project_origin"] == ["github", "azure-repos"]
    assert filters["orgs"] == ["o1", "o2"]
    assert filters["issue_status"] == ["Open"]


def test_export_status_303_empty_body_returns_finished_without_following_redirect() -> None:
    """HTTP 303 with an empty body means FINISHED and does not follow Location."""
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(str(request.url))
        return httpx.Response(
            303,
            headers={"Location": "http://redirect.example/should-not-be-followed"},
            content=b"",
        )

    client = _client(handler)
    try:
        assert export_status(client, "group-1", "exp-1") == "FINISHED"
    finally:
        client.close()
    assert len(seen) == 1
    assert "redirect.example" not in seen[0]


def test_export_status_200_json_returns_status() -> None:
    """HTTP 200 JSON status parsing still returns the status string."""
    client = _client(
        lambda _req: httpx.Response(
            200,
            json={"data": {"attributes": {"status": "STARTED"}}},
        )
    )
    try:
        assert export_status(client, "group-1", "exp-1") == "STARTED"
    finally:
        client.close()


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not-json-body-sentinel",
        b'{"data": {"attributes": {}}}',
    ],
)
def test_export_status_malformed_200_raises_without_echoing_body_or_token(content: bytes) -> None:
    """Malformed 200 poll bodies raise ResultShapeError without echoing body or token."""
    client = _client(lambda _req: httpx.Response(200, content=content))
    try:
        with pytest.raises(ResultShapeError) as exc_info:
            export_status(client, "group-1", "exp-1")
    finally:
        client.close()
    message = str(exc_info.value)
    assert "not-json-body-sentinel" not in message
    assert "snyk-secret-token-value" not in message
