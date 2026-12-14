# fake-snyk-api Specification

## Purpose
Local fake Snyk API server with fabricated data for demos and tests.

## Requirements

### Requirement: Local fake Snyk API server
The repository SHALL include `scripts/fake_snyk_api.py`, built only on the standard library (`http.server`). It SHALL serve, under `/rest`: Export start, export job status, export result, export file download, Group Orgs, Org projects, Org targets, Group and Org audit-log search with cursor pagination, and `self`. It SHALL listen on a configurable host and port, defaulting to `127.0.0.1`, and SHALL be startable from a test fixture on a free port. The export job status endpoint SHALL support returning HTTP `303` with an empty body for a finished job (the default) as well as HTTP `200` with a JSON status body for tests exercising the `200` path. The audit-log search endpoint SHALL return the live object envelope `{"data": {"type": "audit_log_search", "items": [...]}, "links": {...}}` with fabricated flat event objects.

#### Scenario: Exporter runs fully offline
- **WHEN** the fake server is running and `SNYK_API_BASE` points at it
- **THEN** `export` with all collectors completes with exit code 0, exercises the `303` export-completion path and the `data.items` audit-log envelope, and makes no request to any other host

#### Scenario: Binds to localhost by default
- **WHEN** the server starts without a host argument
- **THEN** it listens on `127.0.0.1` only

#### Scenario: Export job 200 JSON mode remains available
- **WHEN** the fake server is configured for `200` JSON export job status responses
- **THEN** `/rest/groups/{group_id}/jobs/export/{export_id}` returns HTTP `200` with `{"data": {"attributes": {"status": "FINISHED"}}}`

### Requirement: Fabricated, realistic data
The fake server SHALL return fabricated data only, with no real customer names, IDs, emails or URLs. The issues CSV SHALL have a few hundred rows, use the documented Export issues column names in order, span several Orgs, include at least one quoted multi-line field, and report a matching `row_count`. Audit-log search SHALL return more than one page.

#### Scenario: Multi-line field present
- **WHEN** the fake export file is downloaded and parsed with the `csv` module
- **THEN** at least one field contains a newline, and the parsed row count equals the reported `row_count`

#### Scenario: Paged audit logs
- **WHEN** the Group audit-log search is called with `size=100`
- **THEN** the response has a cursor to a second page

### Requirement: Fault injection for tests
The fake server SHALL support switches that make it: report `ERRORED` for the first export job, return several result files, report a `row_count` different from the file, return 429 with `Retry-After`, fail one Org's projects call, and fail the audit-log endpoint. With no switches set, it SHALL behave as a healthy API.

#### Scenario: Error then recover
- **WHEN** the error-first switch is set
- **THEN** the first export job reports `ERRORED` and the next job reports `FINISHED`

#### Scenario: Audit-log failure for the exit-code demo
- **WHEN** the audit-log failure switch is set and `export` runs
- **THEN** the run exits 2 with an `incomplete` manifest, while the issues and inventory files are written

### Requirement: Token handling in the fake server
The fake server SHALL require an `Authorization: token <value>` header on `/rest` routes and return 401 without one. It SHALL NOT log header values.

#### Scenario: Missing token
- **WHEN** a request to `/rest/self` has no `Authorization` header
- **THEN** the server returns 401
