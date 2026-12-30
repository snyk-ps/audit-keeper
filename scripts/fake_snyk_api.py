"""Local fake Snyk REST API for demos and tests.

The server uses only the standard library. Every name in the responses is
fabricated. It listens on 127.0.0.1 unless a host is given.

Run it with ``python scripts/fake_snyk_api.py`` and point ``SNYK_API_BASE``
at the printed URL.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

GROUP_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
ISSUE_COLUMNS = (
    "SCORE", "ISSUE_SEVERITY", "SNYK_CVSS_SCORE", "NVD_SEVERITY", "NVD_SCORE",
    "EXPLOIT_MATURITY", "EXPLOIT_MATURITY_CVSS_V4", "SNYK_CVSS_VECTOR", "EPSS_SCORE",
    "EPSS_PERCENTILE", "REACHABILITY", "PROJECT_IS_PRIVATE_TARGET", "ASSET_CLASS",
    "PROJECT_TARGET_RUNTIME", "PROJECT_CRITICALITIES", "PROJECT_LIFECYCLES",
    "ASSET_LIFECYCLE", "PROJECT_ENVIRONMENTS", "COMPUTED_FIXABILITY", "FIXED_IN_AVAILABLE",
    "FIXED_IN_VERSION", "EXISTS_IN_DIRECT_DEPENDENCY", "GROUP_PUBLIC_ID", "ORG_PUBLIC_ID",
    "GROUP_DISPLAY_NAME", "GROUP_SLUG", "ORG_DISPLAY_NAME", "ORG_SLUG", "PROBLEM_ID",
    "PRODUCT_NAME", "PROBLEM_TITLE", "VULN_DB_URL", "ISSUE_TYPE", "ISSUE_SUB_TYPE",
    "ISSUE_URL", "ISSUE_STATUS", "COMMIT_ID", "FILE_PATH", "CODE_REGION",
    "CODE_REGION_DISPLAY_VALUE", "ASSET_FINDING_ID", "CVE", "CWE", "INTRODUCTION_CATEGORY",
    "PACKAGE_NAME_AND_VERSION", "SEMVER_VULNERABLE_RANGE", "VULNERABILITY_PUBLICATION_DATE",
    "HAS_JIRA_ISSUE_ASSIGNED", "CISA_KEV", "LATEST_JIRA_ISSUE", "JIRA_ISSUES",
    "FIRST_INTRODUCED", "LAST_INTRODUCED", "LAST_IGNORED", "LAST_RESOLVED",
    "ISSUE_DELETED_AT", "UPDATED_AT", "PROJECT_PUBLIC_ID", "PROJECT_NAME", "PROJECT_URL",
    "PROJECT_IS_MONITORED", "PROJECT_TYPE", "PROJECT_TYPE_DISPLAY_NAME",
    "PROJECT_TEST_FREQUENCY", "PROJECT_ORIGIN", "PROJECT_TARGET_REF",
    "PROJECT_TARGET_DISPLAY_NAME", "PROJECT_TARGET_SOURCE_TYPE",
    "PROJECT_TARGET_SOURCE_TYPE_DISPLAY_VALUE", "PROJECT_TARGET_UPSTREAM_URL",
    "PROJECT_TARGET_FILE", "PROJECT_COLLECTIONS", "PROJECT_TAGS", "PROJECT_OWNER_EMAIL",
    "PROJECT_OWNER_USERNAME", "ASSET_ID", "PARENT_ASSET_ID", "ASSET_NAME",
    "PARENT_ASSET_NAME", "ASSET_TYPE", "ASSET_TAGS", "REPOSITORY_FRESHNESS",
    "ASSET_APPLICATION", "ASSET_OWNER", "ASSET_CATEGORY", "ASSET_CATALOG_NAME",
)
ORGS = (
    {"id": "11111111-1111-4111-8111-111111111111", "name": "Northwind", "slug": "northwind"},
    {"id": "22222222-2222-4222-8222-222222222222", "name": "River Lab", "slug": "river lab"},
    {"id": "33333333-3333-4333-8333-333333333333", "name": "Traversal", "slug": "../secret"},
    {"id": "44444444-4444-4444-8444-444444444444", "name": "Quiet", "slug": "quiet"},
)


class FakeSnykServer(ThreadingHTTPServer):
    """Threading server that holds fabricated state and fault switches.

    Args:
        host: Bind address. Use ``127.0.0.1``.
        port: Bind port. ``0`` chooses a free port.
        error_first: The first export job reports ``ERRORED``.
        multi_file: Export results contain three files.
        row_count_mismatch: The reported row count is one higher than the file.
        retry_after: The first ``/rest`` request returns 429.
        fail_org: One Org's project list returns 500.
        fail_audit: Audit-log search returns 500.
    """

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        *,
        error_first: bool = False,
        multi_file: bool = False,
        row_count_mismatch: bool = False,
        retry_after: bool = False,
        fail_org: bool = False,
        fail_audit: bool = False,
        export_job_303: bool = True,
        consistent_ignores_disabled_org: bool = False,
    ) -> None:
        super().__init__((host, port), FakeSnykHandler)
        self.error_first = error_first
        self.multi_file = multi_file
        self.row_count_mismatch = row_count_mismatch
        self.retry_after = retry_after
        self.fail_org = fail_org
        self.fail_audit = fail_audit
        self.export_job_303 = export_job_303
        self.consistent_ignores_disabled_org = consistent_ignores_disabled_org
        self.exports: dict[str, dict[str, object]] = {}
        self.requests = 0
        self.retried = False

    @property
    def base_url(self) -> str:
        """Return the base URL, without ``/rest``.

        Returns:
            For example ``http://127.0.0.1:12345``.
        """
        host, port = self.server_address[:2]
        return f"http://{host}:{port}"


class FakeSnykHandler(BaseHTTPRequestHandler):
    """Dispatch fabricated Snyk routes."""

    server: FakeSnykServer

    def log_message(self, format: str, *args: object) -> None:
        """Drop request logs so headers are never written out.

        Args:
            format: Ignored.
            args: Ignored.
        """
        return

    def do_GET(self) -> None:  # noqa: N802 - stdlib handler name
        """Serve a GET route."""
        self._handle()

    def do_POST(self) -> None:  # noqa: N802 - stdlib handler name
        """Serve a POST route."""
        self._handle()

    def _handle(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        if path.startswith("/rest") or path.startswith("/v1"):
            if not self._authorized():
                self._send(401, {"errors": [{"status": "401", "detail": "missing token"}]})
                return
            if self.server.retry_after and not self.server.retried:
                self.server.retried = True
                self.send_response(429)
                self.send_header("Retry-After", "0")
                self.send_header("Content-Type", "application/vnd.api+json")
                self.end_headers()
                self.wfile.write(b"{}")
                return
        self.server.requests += 1
        if path == "/rest/self":
            self._send(200, {"data": {"id": "00000000-0000-4000-8000-000000000001", "type": "user", "attributes": {"name": "Fabricated User", "username": "fabricated"}}})
            return
        if self.command == "POST" and path.startswith("/rest/groups/") and path.endswith("/export"):
            self._start_export()
            return
        if "/jobs/export/" in path:
            export_id = path.rsplit("/", 1)[-1]
            job = self.server.exports.get(export_id, {})
            if job.get("errored"):
                self._send(200, {"data": {"id": export_id, "type": "resource", "attributes": {"status": "ERRORED"}}})
                return
            if self.server.export_job_303:
                result_path = path.replace("/jobs/export/", "/export/")
                self.send_response(303)
                self.send_header("Location", result_path)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self._send(200, {"data": {"id": export_id, "type": "resource", "attributes": {"status": "FINISHED"}}})
            return
        if path.startswith("/rest/groups/") and "/export/" in path and "/jobs/" not in path:
            export_id = path.rsplit("/", 1)[-1]
            self._send(200, self._result(export_id))
            return
        if path.startswith("/files/"):
            export_id, _, part = path[len("/files/") :].partition("/")
            job = self.server.exports[export_id]
            files: list[bytes] = job["files"]  # type: ignore[assignment]
            index = int(part or "1") - 1
            body = files[index]
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path.endswith("/audit_logs/search"):
            if self.server.fail_audit:
                self._send(500, {"errors": [{"status": "500", "detail": "audit failed"}]})
                return
            self._audit(path, query)
            return
        if path.endswith("/orgs") and "/groups/" in path:
            self._page(self._org_resources(), query, "/rest/groups/{group}/orgs")
            return
        if path.endswith("/projects"):
            org_id = path.split("/")[3]
            if self.server.fail_org and org_id == ORGS[0]["id"]:
                self._send(500, {"errors": [{"status": "500", "detail": "projects failed"}]})
                return
            self._page(self._project_resources(org_id), query, path)
            return
        if path.endswith("/targets"):
            org_id = path.split("/")[3]
            self._page(self._target_resources(org_id), query, path)
            return
        if path.startswith("/v1/org/") and path.endswith("/ignores"):
            self._send(200, _v1_ignores())
            return
        if path.startswith("/rest/orgs/") and path.endswith("/policies"):
            org_id = path.split("/")[3]
            if self.server.consistent_ignores_disabled_org and org_id == ORGS[0]["id"]:
                self._send(404, {"errors": [{"status": "404", "detail": "consistent ignores disabled"}]})
                return
            self._send(200, {"data": _code_policies(org_id), "links": {}})
            return
        self._send(404, {"errors": [{"status": "404", "detail": "not found"}]})

    def _authorized(self) -> bool:
        header = self.headers.get("Authorization", "")
        return header.startswith("token ") and len(header) > len("token ")

    def _start_export(self) -> None:
        length = int(self.headers.get("Content-Length", "0"))
        body = json.loads(self.rfile.read(length) or b"{}")
        product = body["data"]["attributes"]["filters"]["product_name"][0]
        export_id = f"export-{len(self.server.exports) + 1}"
        rows = _issue_rows(product)
        files = _split_files(rows) if self.server.multi_file else [_csv(rows)]
        self.server.exports[export_id] = {
            "files": files,
            "rows": len(rows),
            "errored": self.server.error_first and len(self.server.exports) == 0,
        }
        self._send(202, {"data": {"id": export_id, "type": "resource", "attributes": {"status": "PENDING"}}})

    def _result(self, export_id: str) -> dict[str, object]:
        job = self.server.exports[export_id]
        files: list[bytes] = job["files"]  # type: ignore[assignment]
        host = self.server.base_url
        results = [{"url": f"{host}/files/{export_id}/{index}"} for index in range(1, len(files) + 1)]
        row_count = int(job["rows"]) + (1 if self.server.row_count_mismatch else 0)
        return {
            "data": {
                "id": export_id,
                "type": "resource",
                "attributes": {"status": "FINISHED", "row_count": row_count, "results": results},
            }
        }

    def _audit(self, path: str, query: dict[str, list[str]]) -> None:
        events = _events()
        offset = int((query.get("cursor") or ["0"])[0])
        page = events[offset : offset + 100]
        next_link = None
        if offset + 100 < len(events):
            next_link = (
                f"{_rest_path(path)}?version=2024-04-29&cursor={offset + 100}&size=100&sort_order=ASC"
            )
        self._send(
            200,
            {
                "data": {"type": "audit_log_search", "items": page},
                "links": {"next": next_link} if next_link else {},
            },
        )

    def _page(self, resources: list[dict[str, object]], query: dict[str, list[str]], path: str) -> None:
        size = 2
        offset = int((query.get("starting_after") or ["0"])[0])
        page = resources[offset : offset + size]
        links = {}
        if offset + size < len(resources):
            links["next"] = f"{_rest_path(path)}?version=2026-03-25&starting_after={offset + size}"
        self._send(200, {"data": page, "links": links})

    def _org_resources(self) -> list[dict[str, object]]:
        return [
            {"id": org["id"], "type": "org", "attributes": {"name": org["name"], "slug": org["slug"], "group_id": GROUP_ID}}
            for org in ORGS
        ]

    def _project_resources(self, org_id: str) -> list[dict[str, object]]:
        return [
            {
                "id": f"{org_id[:8]}-project-{index}",
                "type": "project",
                "attributes": {
                    "name": f"fabricated-{index}",
                    "origin": "github" if index == 1 else "cli",
                    "type": "sast" if index == 1 else "npm",
                    "status": "active",
                },
                "relationships": {"target": {"data": {"id": f"{org_id[:8]}-target", "type": "target"}}},
            }
            for index in (1, 2)
        ]

    def _target_resources(self, org_id: str) -> list[dict[str, object]]:
        return [
            {
                "id": f"{org_id[:8]}-target",
                "type": "target",
                "attributes": {"display_name": "fabricated/repo", "url": "https://example.invalid/fabricated/repo", "is_private": True},
            }
        ]

    def _send(self, status: int, payload: dict[str, object]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/vnd.api+json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _rest_path(path: str) -> str:
    """Return a next link relative to the REST base."""
    prefix = "/rest"
    return path[len(prefix) :] if path.startswith(prefix) else path


def _issue_rows(product: str) -> list[dict[str, str]]:
    rows = []
    for index in range(300):
        org = ORGS[index % len(ORGS)]
        row = {column: "" for column in ISSUE_COLUMNS}
        row["PROBLEM_ID"] = f"SNYK-FAB-{index:04d}"
        row["PROBLEM_TITLE"] = "quoted\nfield, still one value" if index == 0 else f"Fabricated finding {index}"
        row["ORG_PUBLIC_ID"] = org["id"]
        row["ORG_SLUG"] = org["slug"]
        row["ORG_DISPLAY_NAME"] = org["name"]
        row["GROUP_PUBLIC_ID"] = GROUP_ID
        row["PRODUCT_NAME"] = product
        row["ISSUE_STATUS"] = "Open"
        row["PROJECT_ORIGIN"] = "github"
        row["PROJECT_PUBLIC_ID"] = f"{org['id'][:8]}-project-1"
        rows.append(row)
    return rows


def _csv(rows: list[dict[str, str]]) -> bytes:
    buffer = io.StringIO(newline="")
    writer = csv.DictWriter(buffer, fieldnames=list(ISSUE_COLUMNS), lineterminator="\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8")


def _split_files(rows: list[dict[str, str]]) -> list[bytes]:
    return [_csv(rows[index * 100 : (index + 1) * 100]) for index in range(3)]


def _events() -> list[dict[str, object]]:
    events = []
    for index in range(150):
        content: dict[str, object] = {"before": {}, "after": {"name": "fabricated"}}
        item: dict[str, object] = {
            "created": f"2026-11-01T00:00:{index % 60:02d}Z",
            "event": "org.project.add",
            "group_id": GROUP_ID,
            "org_id": ORGS[index % len(ORGS)]["id"],
            "project_id": "fabricated-project",
            "content": content,
        }
        if index == 0:
            item["user_id"] = "fabricated-user"
        events.append(item)
    return events


def _v1_ignores() -> dict[str, object]:
    return {
        "SNYK-JS-FAB-0001": [
            {
                "*": {
                    "reason": "Fabricated active ignore",
                    "reasonType": "wont-fix",
                    "created": "2026-11-01T00:00:00Z",
                    "expires": "2027-01-01T00:00:00Z",
                    "ignoredBy": {"id": "user-1", "name": "Fabricated User", "email": "fab@example.invalid"},
                    "disregardIfFixable": False,
                }
            }
        ],
        "SNYK-JS-FAB-0002": [
            {
                "pkg@1.0.0": {
                    "reason": "Fabricated expired ignore",
                    "reasonType": "temporary-ignore",
                    "created": "2025-01-01T00:00:00Z",
                    "expires": "2025-06-01T00:00:00Z",
                    "ignoredBy": {"id": "user-2", "name": "Expired User", "email": "exp@example.invalid"},
                    "disregardIfFixable": True,
                }
            }
        ],
    }


def _code_policies(org_id: str) -> list[dict[str, object]]:
    return [
        {
            "id": f"pol-{org_id[:8]}-1",
            "type": "policy",
            "attributes": {
                "issue_id": "SNYK-CODE-FAB-0001",
                "project_id": f"{org_id[:8]}-project-1",
                "target_id": f"{org_id[:8]}-target-1",
                "created_at": "2026-11-01T00:00:00Z",
                "created_by": {"id": "user-1", "name": "Fabricated User", "email": "fab@example.invalid"},
                "action": {"data": {"reason": "Reviewed false positive", "ignore_type": "not-vulnerable", "expires": "2027-02-01T00:00:00Z"}},
                "review": {"status": "approved", "reviewer": "reviewer-1", "reviewed_at": "2026-11-01T01:00:00Z"},
            },
        },
        {
            "id": f"pol-{org_id[:8]}-2",
            "type": "policy",
            "attributes": {
                "issue_id": "SNYK-CODE-FAB-0002",
                "project_id": f"{org_id[:8]}-project-1",
                "target_id": f"{org_id[:8]}-target-1",
                "created_at": "2026-11-02T00:00:00Z",
                "created_by": {"id": "user-2", "name": "Fabricated User 2", "email": "fab2@example.invalid"},
                "action": {"data": {"reason": "Pending review", "ignore_type": "wont-fix", "expires": ""}},
                "review": {"status": "pending"},
            },
        },
    ]


def main(argv: list[str] | None = None) -> int:
    """Start the fake server until interrupted.

    Args:
        argv: Arguments to parse. Defaults to the process arguments.

    Returns:
        Process exit code.
    """
    parser = argparse.ArgumentParser(description="Serve a fabricated Snyk API.")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--error-first", action="store_true")
    parser.add_argument("--multi-file", action="store_true")
    parser.add_argument("--row-count-mismatch", action="store_true")
    parser.add_argument("--retry-after", action="store_true")
    parser.add_argument("--fail-org", action="store_true")
    parser.add_argument("--fail-audit", action="store_true")
    args = parser.parse_args(argv)
    server = FakeSnykServer(
        args.host,
        args.port,
        error_first=args.error_first,
        multi_file=args.multi_file,
        row_count_mismatch=args.row_count_mismatch,
        retry_after=args.retry_after,
        fail_org=args.fail_org,
        fail_audit=args.fail_audit,
    )
    print(f"fake Snyk API at {server.base_url}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
