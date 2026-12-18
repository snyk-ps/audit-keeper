## Context

On `2026-12-11`, a live export run (`20261211T180401Z-6bbf15`, tool version `0.1.0`) against the Aperture Science Group (`34415579-5bdf-41d2-b0ab-f25b5c460efa`) using a Group Admin API key revealed two live API response-shape mismatches:

1. **Export job polling (`src/snyk/export_api.py`)**: For both `Snyk Code` (`eadf54a1-0cee-4e37-9074-fd6849e288b7`) and `Snyk Open Source` (`a9006f42-8121-4298-8790-8943e28f0671`), `POST /rest/groups/{group_id}/export` returned `202`, the first `GET /rest/groups/{group_id}/jobs/export/{export_id}` returned `200`, and the next `GET` returned `303` with an empty body. Because `SnykClient` constructs `httpx.Client` without `follow_redirects=True`, `export_status` receives the `303` response and calls `response.json()["data"]["attributes"]["status"]`, raising `JSONDecodeError: Expecting value: line 1 column 1 (char 0)`.
2. **Audit-log flattening (`src/snyk/collectors/audit_logs.py`)**: `GET /rest/groups/{group_id}/audit_logs/search` returned 13 pages (HTTP `200`, 360,603 bytes in `audit_log.json`, 1,246 events total). Each page's `data` field is an object `{"type": "audit_log_search", "items": [...]}` containing flat event objects (`content`, `created`, `event`, `group_id`, plus optional `org_id`, `project_id`, `user_id`, `note`). `_flatten` iterates `page.json().get("data") or []`, which yields the dict keys `"items"` and `"type"` instead of event dicts, dropping all 1,246 events and leaving `audit_log.csv` header-only (60 bytes, 0 rows, `actor_found.group = false`).

`openspec/specs/` is still empty because `add-snyk-csv-exporter` is not yet archived. This change is a focused bug-fix change layered on top of the current codebase without modifying `openspec/changes/add-snyk-csv-exporter/`.

## Goals / Non-Goals

**Goals:**
- Handle HTTP `303` with an empty body on `export_status` as `FINISHED` without following redirects, parsing the body, or consuming the one job retry.
- Preserve `200` JSON status handling (`PENDING`, `STARTED`, `FINISHED`, `ERRORED`, `ERROR`) and raise a clean, secret-free error if a `200` body is not valid JSON or lacks `data.attributes.status`.
- Extract audit-log events from `data.items` when `data` is an object, mapping flat event fields onto the existing CSV columns (`created,event,group_id,org_id,project_id,actor,content_json`) and setting `actor_found` accurately.
- Keep `audit_log.json` byte-for-byte identical to the raw pages and keep empty-window and watermark behavior unchanged.
- Update `scripts/fake_snyk_api.py` to match the live `data.items` audit-log envelope and to support `303` empty-body export completion alongside `200` JSON status responses.

**Non-Goals:**
- Enabling `follow_redirects=True` on `SnykClient` (which could forward the `Authorization` header to a redirect target).
- Archiving `add-snyk-csv-exporter` or modifying its tasks (`14.1`, `14.2`, `15.1`).
- Changing inventory collection, POST budget tracking, output sink, manifest schema, or watermark advancement rules.
- Resetting the local group watermark in code.

## Decisions

### 1. Treat HTTP 303 as `FINISHED` inside `export_status` without following redirects
- **Decision:** In `src/snyk/export_api.py` (`export_status`), check `if response.status_code == 303: return "FINISHED"` before calling `response.json()`. Keep `httpx.Client` with `follow_redirects=False` (the default).
- **Rationale:** Snyk's Export API signals completion with `303 See Other` pointing to the result resource, with an empty body. Returning `"FINISHED"` lets `_poll` in `src/snyk/collectors/issues.py` exit cleanly and proceed to `export_result(client, group_id, export_id)` via the existing authenticated REST call, without ever forwarding `Authorization` to an unvalidated `Location` header and without triggering `ExportJobFailed` (so the one-retry budget is not consumed).
- **Malformed 200 handling:** Wrap `response.json()` and key lookup (`data.attributes.status`) in `export_status` so `ValueError`/`KeyError`/`TypeError` raises `ResultShapeError` with a message describing the structural problem without echoing the response body or token.
- **Alternative considered:** Enabling `follow_redirects=True` on `httpx.Client` or parsing the `Location` header. Rejected because `export_result` already constructs the canonical `/groups/{group_id}/export/{export_id}` path and avoiding redirect-following eliminates any risk of leaking the API token to an unexpected host.

### 2. Extract audit-log items from `data.items` when `data` is an object
- **Decision:** Add a small helper in `src/snyk/collectors/audit_logs.py` (e.g. `_page_items(payload)`) used by `_flatten`: if `data` is a `dict`, return `data.get("items")` when it is a `list` (otherwise `[]`); if `data` is a `list`, return it directly so any defensive callers still work, while all tests and the fake server are updated to the live `data.items` envelope.
- **Rationale:** Live Snyk `audit_logs/search` (`2024-04-29`) returns `{"data": {"type": "audit_log_search", "items": [...]}, "jsonapi": ..., "links": ...}` with flat event dicts (`created`, `event`, `group_id`, optional `org_id`, `project_id`, `user_id`, `note`, `content`). Existing `_fields` and `_actor` already inspect top-level keys including `user_id` and `content`, so extracting `data.items` fixes both CSV row counts and `actor_found` without changing column layout or raw JSON storage.
- **Alternative considered:** Supporting only `data.items` and raising on list `data`. Supporting `dict` (`data.items`) as the primary live format while gracefully handling empty/missing `items` keeps the flattener resilient; regression tests will explicitly assert the live `data.items` shape and fail if dict keys are iterated.

### 3. Fake Snyk API updates (`scripts/fake_snyk_api.py`)
- **Decision:**
  - Update `_audit` to return `{"data": {"type": "audit_log_search", "items": page}, "links": {"next": next_link} if next_link else {}}` with fabricated flat items using the observed keys (`created`, `event`, `group_id`, `org_id`, `project_id`, `user_id`, `content`).
  - Add a server mode/switch (defaulting to `303` empty body for finished jobs, with an option to return `200` JSON `{"data": {"attributes": {"status": "FINISHED"}}}` when a test specifically exercises the `200` JSON path) so end-to-end runs against the fake server cover the live `303` behavior while unit tests cover both `303` and `200`.

## Live observations (2026-12-14)

Run `20261214T152631Z-0c2930` ran this change's code against the Aperture Science Group with a Group Admin key. Both issue products finished through the `303` path, and the audit-log search returned the `data.items` envelope. Results:

- **Export poll:** each job returned `200` while running, then `303` with an empty body. The result fetch then succeeded, so no retry was consumed. `verify-manifest` passes on all files in the run.
- **Audit log:** 13 pages, 1,299 items, and the CSV has 1,299 data rows. Each page's `data` is `{"type": "audit_log_search", "items": [...]}`. `actor_found.group` is true.
- **Watermark:** the group watermark was reset before this run, so the window covered 90 days (`2026-09-15T15:26:31Z` to `2026-12-14T15:26:31Z`). The pre-reset file is kept in `state/` as `watermarks.json.bak-2026-12-11-pre-reset`.

Shapes recorded for the parent change's `V-3` and `V-2` items were tracked in a roadmap document that has since been removed.

## Risks / Trade-offs

- **[Risk] Group watermark already advanced during the `2026-12-11` run** → Mitigation: Document here that run `20261211T180401Z-6bbf15` advanced the group watermark to `2026-12-11T18:04:01Z` even though `audit_log.csv` was empty. The next live verification of this fix (under `add-snyk-csv-exporter`) will need a manual watermark reset (removing or editing the group entry in `state/watermarks.json`) or an explicit `from` override to re-pull the 90-day window. This is a verification step, not a code change.
- **[Risk] Existing unit tests stubbing `data` as a list** → Mitigation: Update those tests to use the live `data.items` envelope and add a dedicated regression test that fails if `_flatten` iterates `data`'s keys.
