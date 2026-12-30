# snyk-api-client Specification

## Purpose
Region-aware REST and V1 client with pinned versions, auth headers, retries, pagination, timeouts, and structured per-call logging.

## Requirements

### Requirement: Region-aware base URLs
The client SHALL derive the REST base as `{SNYK_API_BASE}/rest` and the V1 base as `{SNYK_API_BASE}/v1`, ignoring a trailing slash on `SNYK_API_BASE`.

#### Scenario: US-02 default
- **WHEN** `SNYK_API_BASE` is unset
- **THEN** REST calls go to `https://api.us.snyk.io/rest/...`

#### Scenario: Fake server base
- **WHEN** `SNYK_API_BASE=http://127.0.0.1:8765/`
- **THEN** REST calls go to `http://127.0.0.1:8765/rest/...`

### Requirement: Authentication and media type headers
Every request SHALL send `Authorization: token <SNYK_TOKEN>`. REST requests SHALL send `Accept: application/vnd.api+json`, and REST requests with a body SHALL send `Content-Type: application/vnd.api+json`. V1 requests (such as `GET /v1/org/{org_id}/project/{project_id}/ignores`) SHALL send `Accept: application/json` and SHALL NOT send a REST `version` query parameter. Export file downloads from signed URLs SHALL NOT send the `Authorization` header.

#### Scenario: REST headers present
- **WHEN** a REST GET is made
- **THEN** the request has the `Authorization` and `Accept: application/vnd.api+json` headers

#### Scenario: V1 headers present
- **WHEN** a V1 GET is made to `/org/{org_id}/project/{project_id}/ignores`
- **THEN** the request targets `{SNYK_API_BASE}/v1/org/{org_id}/project/{project_id}/ignores` with `Authorization` and `Accept: application/json`, no `version` query parameter, and uses the shared retry and structured logging behavior

#### Scenario: Token not sent to file storage
- **WHEN** an export result file is downloaded from a signed storage URL
- **THEN** the download request has no `Authorization` header

### Requirement: Pinned API versions
Every REST request SHALL carry an explicit `version` query parameter. Versions SHALL be defined as constants in one module: Export `2024-10-15`, Audit Logs `2024-04-29`, Orgs, projects, targets and self pinned to their latest GA version in the published spec, and Policies (`SNYK_API_VERSION_POLICIES`) pinned to its verified GA version. Each version SHALL be overridable from configuration. The versions used SHALL be recorded in the run manifest.

#### Scenario: Version on every REST call
- **WHEN** any REST call is made (including Policies)
- **THEN** its query string includes `version=` with that endpoint's configured version

#### Scenario: Override a version
- **WHEN** the configuration overrides the policies or audit-logs version
- **THEN** those calls use the override and the manifest records the override

### Requirement: Retries with backoff
The client SHALL retry on HTTP 429, on 5xx responses and on connection or read timeouts, using exponential backoff with jitter and a bounded number of attempts. When a response includes `Retry-After`, the client SHALL wait at least that long before the next attempt. It SHALL NOT retry other 4xx responses. Export start (POST) SHALL be retried only on 429 and on 5xx responses that were received before the job was created, never after an unknown outcome, so a retry cannot spend the POST budget twice without counting it.

#### Scenario: Recovers from 429
- **WHEN** the first two attempts return 429 with `Retry-After: 1` and the third returns 200
- **THEN** the call returns the 200 response, waited at least 1 second before each retry, and logged three attempts

#### Scenario: Gives up after the limit
- **WHEN** every attempt returns 503
- **THEN** the call raises an error after the configured maximum attempts

#### Scenario: No retry on 403
- **WHEN** a call returns 403
- **THEN** it raises immediately after one attempt

### Requirement: Timeouts
Every request SHALL use explicit connect and read timeouts. Each collector SHALL also have an overall time limit. A collector that exceeds its limit SHALL be marked `failed` with a timeout error, and the run SHALL continue with the other collectors.

#### Scenario: Collector time limit
- **WHEN** a collector is still running when its time limit expires
- **THEN** the collector is marked `failed` with a timeout summary and the next collector starts

### Requirement: Cursor pagination
The client SHALL follow `links.next` until it is absent or empty, yielding each page's data in order. Relative `links.next` values SHALL resolve against the REST base. Every page request SHALL keep the `version` parameter.

#### Scenario: Three pages
- **WHEN** a list endpoint returns three pages linked by `links.next`
- **THEN** the client yields the items from all three pages in order and makes exactly three requests

#### Scenario: Relative next link
- **WHEN** `links.next` is `/orgs/abc/projects?version=2024-10-15&starting_after=xyz`
- **THEN** the next request goes to `{REST base}/orgs/abc/projects?version=2024-10-15&starting_after=xyz`

### Requirement: Structured per-call logging
The client SHALL emit one JSON log line per HTTP attempt with `method`, `path`, `status`, `duration_ms`, `run_id` and `attempt`. The logged path SHALL NOT include query parameters that carry signatures or secrets, and signed download URLs SHALL be logged by host and path only. Request and response bodies SHALL NOT be logged.

#### Scenario: Log line fields
- **WHEN** one GET succeeds on its first attempt
- **THEN** exactly one log line is emitted containing those six fields, with `attempt` equal to 1

#### Scenario: Signed URL query stripped
- **WHEN** an export file is downloaded from a URL with a signature in its query string
- **THEN** the log line contains the URL host and path but not the query string
