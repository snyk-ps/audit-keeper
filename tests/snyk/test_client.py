"""Tests for the Snyk HTTP client."""

import io
import json
import logging

import httpx
import pytest

from common.logging import configure_logging, set_redacted_secrets
from snyk.client import SnykClient
from snyk.errors import SnykError
from snyk.versions import DEFAULT_VERSIONS

TOKEN = "snyk-test-token-do-not-log"


def _client(handler, sleeper=None, attempts=5) -> SnykClient:
    return SnykClient(
        token=TOKEN,
        api_base="http://snyk.test",
        versions=DEFAULT_VERSIONS,
        run_id="run-1",
        max_attempts=attempts,
        transport=httpx.MockTransport(handler),
        sleeper=sleeper or (lambda _seconds: None),
    )


def test_rest_headers_and_version() -> None:
    """REST calls send the token, the JSON:API accept header and a version."""
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers["authorization"]
        seen["accept"] = request.headers["accept"]
        seen["url"] = str(request.url)
        return httpx.Response(200, json={"data": {}})

    _client(handler).request("GET", "/self")
    assert seen["auth"] == f"token {TOKEN}"
    assert seen["accept"] == "application/vnd.api+json"
    assert seen["url"].endswith("/rest/self?version=2026-03-25")


def test_download_does_not_send_the_token() -> None:
    """A signed file URL is fetched without Authorization."""

    def handler(request: httpx.Request) -> httpx.Response:
        assert "authorization" not in request.headers
        return httpx.Response(200, content=b"csv")

    chunks = list(_client(handler).iter_download("http://files.test/export.csv?X-Amz-Signature=secret"))
    assert b"".join(chunks) == b"csv"


def test_retries_429_and_honours_retry_after() -> None:
    """Two 429 responses are retried, waiting at least Retry-After."""
    calls = {"n": 0}
    delays: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        if calls["n"] < 3:
            return httpx.Response(429, headers={"Retry-After": "1"})
        return httpx.Response(200, json={"ok": True})

    response = _client(handler, sleeper=delays.append).request("GET", "/self")
    assert response.status_code == 200
    assert calls["n"] == 3
    assert delays and all(delay >= 1 for delay in delays)


def test_gives_up_on_repeated_503() -> None:
    """A persistent 503 fails after the attempt limit."""

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(503)

    with pytest.raises(SnykError):
        _client(handler, attempts=3).request("GET", "/self")


def test_does_not_retry_403() -> None:
    """A 403 is returned immediately."""
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        return httpx.Response(403)

    with pytest.raises(SnykError) as exc_info:
        _client(handler).request("GET", "/self")
    assert exc_info.value.status == 403
    assert calls["n"] == 1


def test_post_timeout_is_not_retried() -> None:
    """A POST that times out is not sent again."""
    calls = {"n": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        calls["n"] += 1
        raise httpx.ReadTimeout("timed out")

    with pytest.raises(SnykError):
        _client(handler).request("POST", "/groups/g/export", json_body={"data": {}})
    assert calls["n"] == 1


def test_pagination_follows_relative_next() -> None:
    """A relative next link is resolved against the REST base."""
    urls: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        urls.append(str(request.url))
        if "starting_after" not in str(request.url):
            return httpx.Response(
                200,
                json={
                    "data": [{"id": "1"}],
                    "links": {"next": "/orgs/abc/projects?version=2026-03-25&starting_after=xyz"},
                },
            )
        return httpx.Response(200, json={"data": [{"id": "2"}], "links": {}})

    pages = list(_client(handler).paginate("/orgs/abc/projects"))
    assert [row["id"] for page in pages for row in page.json()["data"]] == ["1", "2"]
    assert urls[1] == "http://snyk.test/rest/orgs/abc/projects?version=2026-03-25&starting_after=xyz"


def test_next_link_with_rest_prefix_is_not_doubled() -> None:
    """The live API returns next links that start with /rest; they must not double."""
    client = _client(lambda request: httpx.Response(200, json={"data": [], "links": {}}))
    resolved = client.resolve_next(
        "/rest/orgs/abc/projects?version=2026-03-25&limit=10&starting_after=v1.x"
    )
    assert resolved == "http://snyk.test/rest/orgs/abc/projects?version=2026-03-25&limit=10&starting_after=v1.x"
    client.close()


def test_absolute_next_link_is_returned_unchanged() -> None:
    """An absolute next URL is used as given."""
    client = _client(lambda request: httpx.Response(200, json={"data": [], "links": {}}))
    link = "https://api.snyk.io/rest/orgs/abc/projects?starting_after=x"
    assert client.resolve_next(link) == link
    client.close()


def test_log_line_has_fields_and_drops_the_signature() -> None:
    """One JSON line per call, with the signed query removed and no token."""
    stream = io.StringIO()
    configure_logging("INFO", stream)
    set_redacted_secrets([TOKEN])

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"csv")

    list(_client(handler).iter_download("http://files.test/export.csv?X-Amz-Signature=secret"))
    line = json.loads(stream.getvalue().strip())
    assert line["method"] == "GET"
    assert line["status"] == 200
    assert line["run_id"] == "run-1"
    assert line["attempt"] == 1
    assert "duration_ms" in line
    assert "secret" not in line["path"]
    assert TOKEN not in stream.getvalue()
    logging.getLogger("audit_keeper").handlers.clear()
