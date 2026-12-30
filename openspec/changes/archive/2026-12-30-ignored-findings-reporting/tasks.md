## 1. Pre-implementation verification (VERIFY gates)

- [x] 1.1 Verify V-1 against Snyk docs and a live test Group: confirm exact REST Policies endpoint path, query filters, pagination envelope, pinned GA `SNYK_API_VERSION_POLICIES`, attribute names (`reason`, `reason_type`, `expires_at`, `created_at`, `ignored_by`, review/approval state and reviewer), V1 ignores payload structure, and the exact Consistent-Ignores-disabled error response; record findings in `design.md`. *(verified 2026-12-30 on Aperture Science test Group, run `20261230T153024Z-c509ce`)*
- [x] 1.2 Verify V-2 for ignore approvals: confirm the exact audit-log `event` name(s) and `content` keys for Ignore Approval Workflow reviewer actions and the token scopes required for V1 ignores and Policies reads; record findings in `design.md`. *(verified 2026-12-30 on Aperture Science test Group, run `20261230T153024Z-c509ce`)*

## 2. Configuration, paths, and manifest updates

- [x] 2.1 Add `IGNORES_ENABLED` (default `true`), `IGNORES_INCLUDE_EXPIRED` (default `true`), `IGNORES_APPROVAL_FROM_AUDIT_LOGS` (default `true`), and `SNYK_API_VERSION_POLICIES` to `src/config/settings.py`, `src/snyk/versions.py`, `.env.example`, and `CONFIGURATION.md`; add unit tests in `tests/config/test_settings.py` and `tests/snyk/test_versions.py`.
- [x] 2.2 Add `ignores_path(product, run_id, started_at, ext)` to `src/integrations/paths.py` producing `{product}/group/YYYY/MM/DD/{run_id}/ignores.raw.json` and `ignores.csv`; add unit tests in `tests/integrations/test_paths.py`.
- [x] 2.3 Extend `FileEntry` and manifest building in `src/common/manifest.py` to support `source_path` and `source_sha256` on derived files and `warnings` on collector entries; add unit tests in `tests/common/test_manifest.py`.

## 3. Snyk API client and ignores wrappers

- [x] 3.1 Add `request_v1` to `src/snyk/client.py` targeting `{SNYK_API_BASE}/v1` with `Authorization`, `Accept: application/json`, shared retries/`Retry-After`, timeouts, and structured per-call logging (no `version` query param); add unit tests in `tests/snyk/test_client.py`.
- [x] 3.2 Implement `src/snyk/ignores_api.py` with read-only `fetch_project_ignores` (V1 `GET /v1/org/{org_id}/project/{project_id}/ignores`) and `iter_org_ignore_policies` (REST Policies paginated `GET`, detecting Consistent-Ignores-disabled responses); add unit tests in `tests/snyk/test_ignores_api.py`.

## 4. Ignores collector

- [x] 4.1 Implement `src/snyk/collectors/ignores.py`: Open Source V1 per-project walk and Code REST per-Org walk with `INVENTORY_CONCURRENCY` bounded concurrency, per-Org failure isolation, Consistent-Ignores-disabled handling, `ignores.raw.json` storage, 19-column normalised `ignores.csv` (`derived: true`, `source_path`, `source_sha256`), `IGNORES_INCLUDE_EXPIRED` filtering, and empty-result header-only CSV handling.
- [x] 4.2 Implement explicit approval correlation in `src/snyk/collectors/ignores.py` (source-native → unambiguous audit-log correlation by `org_id`, `project_id`, and timestamp when `IGNORES_APPROVAL_FROM_AUDIT_LOGS=true` → `unavailable`), per-source coverage counts in manifest extras, and non-fatal Export CSV `Ignored`-row cross-check warnings.
- [x] 4.3 Add deadline enforcement (`COLLECTOR_TIMEOUT_SECONDS`) and progress checkpointing under `STATE_DIR` so a deadline stops cleanly with `incomplete` status (exit code 2).
- [x] 4.4 Add unit tests in `tests/snyk/collectors/test_ignores.py` covering Open Source + Code collection, Consistent Ignores disabled, zero-ignore projects, expired filtering, approval provenance (`policy`/`v1`, `audit-log`, `unavailable`), Export cross-check warning, per-Org failure isolation, and deadline checkpointing.

## 5. CLI integration and fake Snyk API

- [x] 5.1 Update `src/commands/export.py` to add `ignores` to `--collectors` (and default set when `IGNORES_ENABLED=true`), pass same-run inventory projects, audit-log pages, and Export CSV outputs into `collect_ignores`, and include `ignores` paths in `--dry-run`; update `tests/test_main.py` and command tests.
- [x] 5.2 Update `scripts/fake_snyk_api.py` with fabricated V1 ignores and REST Code policies routes (including entries with and without a reviewer, expired ignores, 429 fault injection, and a Consistent-Ignores-disabled switch); update `tests/scripts/test_fake_snyk_api.py` and `tests/integration/test_export_flow.py`.

## 6. Verification and security checks

- [x] 6.1 Run `uv run pytest` and confirm all unit and end-to-end tests pass without contacting any non-loopback host.
- [x] 6.2 Run a Snyk Code scan over all new and modified files under `src/` and `scripts/` and confirm zero high or critical vulnerabilities.

## 7. Archive

- [ ] 7.1 Merge `openspec/specs/` only when archiving: do **not** copy or merge `openspec/changes/ignored-findings-reporting/specs/*.md` into `openspec/specs/` during implementation; run `openspec archive ignored-findings-reporting` (or project equivalent) to fold deltas into canonical specs.
