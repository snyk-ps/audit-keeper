## 1. Export job 303 completion handling

- [x] 1.1 Update `export_status` in `src/snyk/export_api.py` so HTTP `303` returns `"FINISHED"` immediately without calling `response.json()` or following redirects, while preserving `200` JSON status parsing (`PENDING`, `STARTED`, `FINISHED`, `ERRORED`, `ERROR`) and raising `ResultShapeError` (without echoing body or token) if a `200` response body is not valid JSON or lacks `data.attributes.status`.
- [x] 1.2 Add unit tests in `tests/snyk/test_export_api.py` and `tests/snyk/collectors/test_issues.py` covering `303` empty-body completion (confirming no redirect is followed, no retry is consumed, and result fetch proceeds), `200` JSON status polling, and malformed `200` poll bodies.

## 2. Audit-log `data.items` flattening

- [x] 2.1 Update `_flatten` in `src/snyk/collectors/audit_logs.py` to extract event items from `data.items` when `data` is an object (`{"type": "audit_log_search", "items": [...]}`), mapping flat event fields (`created`, `event`, `group_id`, optional `org_id`, `project_id`, `user_id`, `content`) onto the existing CSV columns while keeping `audit_log.json` raw pages and watermark rules unchanged.
- [x] 2.2 Update existing audit-log tests in `tests/snyk/collectors/test_audit_logs.py` to use the live `data.items` envelope, and add a regression test with fabricated flat events that fails if `_flatten` iterates `data`'s keys instead of `data.items`, plus coverage for empty `items`, missing optional fields, and `actor_found`.

## 3. Fake Snyk API updates

- [x] 3.1 Update `scripts/fake_snyk_api.py` so `/audit_logs/search` returns `{"data": {"type": "audit_log_search", "items": [...]}, "links": {...}}` with fabricated flat event objects using the observed keys, and `/jobs/export/{export_id}` returns HTTP `303` with an empty body for finished jobs by default while retaining a switch for `200` JSON status responses.
- [x] 3.2 Update integration/end-to-end tests that use `scripts/fake_snyk_api.py` so they verify both the `303` export-completion path and the `data.items` audit-log CSV output offline.

## 4. Verification

- [x] 4.1 Run the full unit test suite (`uv run pytest`) and confirm all tests pass.
- [x] 4.2 Run a Snyk Code scan over the edited files and confirm no high or critical vulnerabilities are introduced.

## 5. Archive

- [ ] 5.1 Merge `openspec/specs/` only when archiving: do not copy or merge `openspec/changes/fix-export-poll-303-and-audit-items/specs/*.md` into `openspec/specs/` during implementation; run `openspec archive fix-export-poll-303-and-audit-items` to fold deltas into canonical specs.
