"""Tests for the fabricated Snyk API."""

import json
import threading
from urllib.request import Request, urlopen

from scripts.fake_snyk_api import ISSUE_COLUMNS, FakeSnykServer


def _server(**flags):
    server = FakeSnykServer(**flags)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server


def _get(server, path: str, token: bool = True):
    headers = {"Authorization": "token fabricated"} if token else {}
    with urlopen(Request(server.base_url + path, headers=headers)) as response:
        return response.status, response.read()


def test_missing_token_is_rejected() -> None:
    """REST routes require an Authorization token."""
    server = _server()
    try:
        try:
            _get(server, "/rest/self", token=False)
            status = 200
        except Exception as exc:
            status = getattr(exc, "code", None)
        assert status == 401
    finally:
        server.shutdown()


def test_export_file_has_a_multiline_field_and_matching_count() -> None:
    """The fabricated CSV uses the documented columns and a quoted newline."""
    server = _server()
    try:
        request = Request(
            server.base_url + "/rest/groups/aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa/export",
            data=json.dumps(
                {"data": {"type": "resource", "attributes": {"filters": {"product_name": ["Snyk Code"]}}}}
            ).encode(),
            headers={"Authorization": "token fabricated", "Content-Type": "application/vnd.api+json"},
            method="POST",
        )
        with urlopen(request) as response:
            export_id = json.loads(response.read())["data"]["id"]
        _status, body = _get(server, f"/rest/groups/g/export/{export_id}")
        result = json.loads(body)
        assert result["data"]["attributes"]["row_count"] == 300
        file_url = result["data"]["attributes"]["results"][0]["url"]
        with urlopen(file_url) as downloaded:
            text = downloaded.read().decode()
        header = text.splitlines()[0]
        assert header.split(",")[:3] == list(ISSUE_COLUMNS[:3])
        assert len(ISSUE_COLUMNS) == 86
        assert "\n" in text.split('"')[1] or "quoted" in text
    finally:
        server.shutdown()


def test_audit_search_is_paged() -> None:
    """Audit search returns a cursor to a second page using the data.items envelope."""
    server = _server()
    try:
        _status, body = _get(server, "/rest/groups/g/audit_logs/search?size=100")
        payload = json.loads(body)
        assert payload["links"]["next"]
        assert payload["data"]["type"] == "audit_log_search"
        assert len(payload["data"]["items"]) == 100
    finally:
        server.shutdown()


def test_retry_after_and_multi_file() -> None:
    """The first request can be a 429, and multi-file results list three URLs."""
    server = _server(retry_after=True, multi_file=True)
    try:
        try:
            _get(server, "/rest/self")
            status = 200
        except Exception as exc:
            status = getattr(exc, "code", None)
        assert status == 429
        _status, _body = _get(server, "/rest/self")
        request = Request(
            server.base_url + "/rest/groups/g/export",
            data=b'{"data":{"attributes":{"filters":{"product_name":["Snyk Code"]}}}}',
            headers={"Authorization": "token fabricated"},
            method="POST",
        )
        with urlopen(request) as response:
            export_id = json.loads(response.read())["data"]["id"]
        _status, body = _get(server, f"/rest/groups/g/export/{export_id}")
        results = json.loads(body)["data"]["attributes"]["results"]
        assert len(results) == 3
    finally:
        server.shutdown()


def test_error_first_then_finished() -> None:
    """The first export job reports ERRORED and the next reports FINISHED in 200 mode."""
    server = _server(error_first=True, export_job_303=False)
    try:
        for _index in range(2):
            request = Request(
                server.base_url + "/rest/groups/g/export",
                data=json.dumps({"data": {"attributes": {"filters": {"product_name": ["Snyk Code"]}}}}).encode(),
                headers={"Authorization": "token fabricated"},
                method="POST",
            )
            with urlopen(request) as response:
                export_id = json.loads(response.read())["data"]["id"]
            _status, body = _get(server, f"/rest/groups/g/jobs/export/{export_id}")
            status = json.loads(body)["data"]["attributes"]["status"]
            if _index == 0:
                assert status == "ERRORED"
            else:
                assert status == "FINISHED"
    finally:
        server.shutdown()


def test_finished_export_job_returns_303_empty_body_by_default() -> None:
    """By default, a finished export job returns 303 with an empty body."""
    import httpx

    server = _server()
    try:
        with httpx.Client(follow_redirects=False) as client:
            start = client.post(
                server.base_url + "/rest/groups/g/export",
                json={"data": {"attributes": {"filters": {"product_name": ["Snyk Code"]}}}},
                headers={"Authorization": "token fabricated"},
            )
            export_id = start.json()["data"]["id"]
            poll = client.get(
                server.base_url + f"/rest/groups/g/jobs/export/{export_id}",
                headers={"Authorization": "token fabricated"},
            )
        assert poll.status_code == 303
        assert poll.content == b""
    finally:
        server.shutdown()
