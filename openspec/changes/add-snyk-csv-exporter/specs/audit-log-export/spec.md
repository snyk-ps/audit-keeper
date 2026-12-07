## ADDED Requirements

### Requirement: Group audit-log search with an explicit window
The audit-logs collector SHALL call `GET /rest/groups/{group_id}/audit_logs/search` with `version=2024-04-29`, `from` (inclusive, RFC3339 UTC), `to` (exclusive, RFC3339 UTC), `size=100` and `sort_order=ASC`. It SHALL follow the response cursor until the results are exhausted. It SHALL always send `from`, because the API otherwise defaults to the start of yesterday. `to` SHALL be the run start time.

#### Scenario: Window parameters sent
- **WHEN** the collector runs with a watermark of `2026-10-30T00:00:00Z` and a run start of `2026-11-06T14:00:00Z`
- **THEN** the first request has `from=2026-10-30T00:00:00Z`, `to=2026-11-06T14:00:00Z`, `size=100` and `sort_order=ASC`

#### Scenario: Cursor pagination
- **WHEN** the API returns three pages linked by a cursor
- **THEN** all three pages are fetched and their items appear in the output in order

### Requirement: Watermark per scope
The collector SHALL store one watermark per scope (the Group and each Org) in `STATE_DIR`. With no watermark, `from` SHALL be the run start minus the lookback period (default 90 days, configurable). With a watermark, `from` SHALL be the previous run's `to`. The watermark SHALL advance to this run's `to` only after that scope's files are durably written. A failed scope SHALL keep its old watermark.

#### Scenario: First run looks back 90 days
- **WHEN** there is no watermark and the run starts at `2026-11-06T14:00:00Z`
- **THEN** `from` is `2026-08-08T14:00:00Z`

#### Scenario: Watermark advances only after the write
- **WHEN** all pages are fetched but writing the CSV fails
- **THEN** the stored watermark is unchanged

#### Scenario: Next run continues without a gap
- **WHEN** a run with `to=2026-11-06T14:00:00Z` succeeds and the next run starts
- **THEN** the next run's `from` is `2026-11-06T14:00:00Z`

### Requirement: Optional per-Org search
When per-Org audit logs are enabled (default off), the collector SHALL also call `GET /rest/orgs/{org_id}/audit_logs/search` for each in-scope Org (the `SNYK_ORG_IDS` list, or every Org in the Group), each with its own watermark and output. A failure for one Org SHALL be recorded and SHALL NOT stop the other scopes.

#### Scenario: Disabled by default
- **WHEN** per-Org audit logs are not enabled
- **THEN** only the Group scope is queried

#### Scenario: One Org fails
- **WHEN** per-Org audit logs are enabled and one Org returns 403
- **THEN** the other scopes are written and advance their watermarks, the failing Org keeps its watermark, and the collector is marked `failed` with that Org named

### Requirement: Raw JSON and flattened CSV outputs
For each scope the collector SHALL write `audit_log.json`, a JSON array whose elements are the raw page response bodies exactly as returned (the evidence of record), and `audit_log.csv` with columns `created,event,group_id,org_id,project_id,actor,content_json`. `content_json` SHALL be the item's `content` serialised as compact JSON. `actor` SHALL come from a top-level actor or user field, or from an actor or user field inside `content`, and SHALL be empty when none is present. The manifest SHALL record, per scope, whether any actor value was found.

#### Scenario: Raw pages preserved
- **WHEN** two pages are fetched
- **THEN** `audit_log.json` parses as an array of two elements, and each element's bytes equal that page's response body

#### Scenario: Actor found inside content
- **WHEN** an item has no top-level actor but `content` has a user id
- **THEN** that row's `actor` holds the user id and the manifest records actor found as true

#### Scenario: No actor anywhere
- **WHEN** no item has an actor field
- **THEN** the `actor` column is empty on every row and the manifest records actor found as false

### Requirement: Empty windows still produce evidence
When a scope returns no events, the collector SHALL still write a header-only `audit_log.csv` and an `audit_log.json` containing the single empty page, and record them in the manifest with zero rows, so an auditor can see the job ran for that window.

#### Scenario: Empty window
- **WHEN** the API returns zero events for the window
- **THEN** both files are written, the CSV has only the header row, the manifest lists them with row count 0, and the watermark advances
