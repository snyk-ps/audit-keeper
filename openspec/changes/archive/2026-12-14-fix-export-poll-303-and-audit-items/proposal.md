## Why

A live export against the Aperture Science Snyk Group (`34415579-5bdf-41d2-b0ab-f25b5c460efa`) on `2026-12-11` (run id `20261211T180401Z-6bbf15`, tool version `0.1.0`, manifest `out/manifests/2026/12/11/20261211T180401Z-6bbf15/manifest.json`) exposed two response-shape mismatches between the live Snyk REST API and what the exporter and fake server assume. Inventory succeeded (3 Orgs, 73 projects, 13 targets), but the issues collector failed after Snyk had already finished both export jobs, and the audit-logs collector produced a header-only CSV (0 rows, `actor_found: false`) despite capturing 1,246 events across 13 pages in `audit_log.json`. Both shapes were previously marked as VERIFY items in `add-snyk-csv-exporter` and now block live verification.

## What Changes

- **Export job polling (`issues-export`)**: Treat HTTP `303` with an empty body from `GET /rest/groups/{group_id}/jobs/export/{export_id}` as job completion (`FINISHED`), without parsing the body or following the redirect, and proceed directly to `GET /rest/groups/{group_id}/export/{export_id}`. Keep existing `200` JSON status handling (`PENDING`, `STARTED`, `FINISHED`, `ERRORED`, `ERROR`) intact, and fail cleanly on malformed `200` JSON bodies without echoing body contents or tokens.
- **Audit-log flattening (`audit-log-export`)**: Read events from `data.items` when the audit-log search response returns `data` as an object (`{"type": "audit_log_search", "items": [...]}`) instead of iterating `data` directly. Map flat event objects (`created`, `event`, `group_id`, optional `org_id`, `project_id`, `user_id`, `content`) onto the existing CSV columns while preserving raw page bodies byte-for-byte in `audit_log.json` and keeping existing watermark rules unchanged.
- **Fake Snyk API (`fake-snyk-api`)**: Update `scripts/fake_snyk_api.py` so `/audit_logs/search` returns the live `data.items` envelope (`{"data": {"type": "audit_log_search", "items": [...]}, "links": {...}}`) and so `/jobs/export/{export_id}` supports returning HTTP `303` with an empty body for finished jobs (while still supporting `200` JSON status responses for unit tests).
- **Tests**: Update existing tests that stub the old `data`-as-array audit-log shape, add regression tests for both fixes, and ensure every changed public function has unit test coverage.

## Capabilities

Note: `openspec/specs/` is currently empty because the parent change `add-snyk-csv-exporter` has not yet been archived. The modified capabilities below reference the baseline requirements defined in `openspec/changes/add-snyk-csv-exporter/specs/`.

### New Capabilities

None.

### Modified Capabilities

- `issues-export`: Update the polling requirement so HTTP `303` with an empty body means the job is finished (without following redirects or parsing the body) and does not consume the one retry, while keeping `200` JSON status handling and failing cleanly on malformed `200` bodies.
- `audit-log-export`: Update the flattened-CSV requirement to read events from `data.items` when `data` is an object and map flat item fields onto the existing CSV columns, while keeping raw JSON, empty-window, and watermark behavior unchanged.
- `fake-snyk-api`: Update the fake server's audit-log search response to use the live `data.items` envelope and add `303` empty-body completion support for export job polling alongside `200` JSON status responses.

## Impact

- **Code:** `src/snyk/export_api.py`, `src/snyk/collectors/audit_logs.py`, and `scripts/fake_snyk_api.py` (plus targeted test updates under `tests/`).
- **Dependencies:** None. No new runtime or dev dependencies.
- **Out of scope:** `add-snyk-csv-exporter` (and its tasks 14.1, 14.2, 15.1) is not edited or archived. Inventory, POST budget, output sink, manifest schema, and watermark advancement rules are unchanged. Resetting the group watermark advanced by the `2026-12-11` run is a manual verification step, not a code change.
