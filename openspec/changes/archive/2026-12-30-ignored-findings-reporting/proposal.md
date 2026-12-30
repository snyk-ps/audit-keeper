## Why

Ecolab asked for every ignored finding, with its justification, expiry, actor, date and approval record (P2-FR-2, D10). Snyk's Ignore Approval Workflow is enabled for them. Today the issues collector captures only the `Ignored` state and the `LAST_IGNORED` timestamp from the Export CSV. That shows an issue is ignored, not why, by whom, until when, or who approved it. An auditor testing SOC 2 change-management and exception controls (CC7, CC8.1) needs those fields. Snyk shows current ignore state only, so each week without capture is history that cannot be recovered.

The reference script `snyk-org-ignores-to-csv.py` (snyk-labs/rest-api-examples) shows the basic pattern: walk each Org and Project, read its ignores, write one flat CSV. This change applies that pattern inside Audit Keeper's collector, sink and manifest contracts. It adds Group-wide scale, retries, deadlines, per-Org failure isolation, evidence-of-record storage and approval data, none of which the script covers.

The approver source is unverified (R2, V-1). The Code policies API lists a review state but the attributes mapped so far do not name the reviewer, and the Open Source ignores source (V1, per project) has no known approval field. The approver may have to come from audit-log events (V-2). This change therefore makes approval correlation explicit, records its provenance, and does not guess.

## What Changes

- New `ignores` collector, selectable with `export --collectors ignores`, included in the default set. It runs independently of the other collectors; a failure marks only this collector `failed` (exit code 2).
- Two sources, one per product:
  - **Snyk Open Source**: per-project ignores from the V1 endpoint `GET /v1/org/{org_id}/project/{project_id}/ignores`, for projects that pass the configured origin and product filters.
  - **Snyk Code**: ignore policies from the REST Policies API for each Org (Consistent Ignores), including the review state. Endpoint, filters and attribute names are VERIFY.
  - Both sources are listed in the manifest. If an Org has Consistent Ignores disabled, the manifest records that and the collector does not fail.
- Inputs come from the inventory collector's project list (same run), so the ignores walk reuses bounded concurrency (`INVENTORY_CONCURRENCY`) and per-Org failure isolation. Projects with zero ignores still count in the manifest.
- Outputs per run, per product:
  - `ignores.raw.json`: API responses as returned, concatenated, as the evidence of record.
  - `ignores.csv`: normalised, one row per ignore, marked `derived: true` with `source_path` and `source_sha256` pointing at the raw file.
  - Columns: `product, org_id, org_slug, project_id, target_id, issue_id, issue_type, ignore_path, reason_type, reason, created_at, expires_at, ignored_by, ignored_by_email, disregard_if_fixable, approval_status, approved_by, approved_at, approval_source`.
  - Empty windows still produce a header-only CSV and a manifest entry.
- Approval record:
  - `approval_status` comes from the source when present (Code policy review state).
  - `approved_by` and `approved_at` come from the source when present. Otherwise they are correlated from audit-log events by `org_id`, `project_id` and time, and `approval_source` is set to `audit-log` with the event reference. If neither source has the value, the fields stay empty and `approval_source` is `unavailable`. The correlation never invents a value.
  - The manifest records how many rows had a reviewer from each source, so an auditor can see coverage.
- Cross-check against the Export CSV: after both are stored, count `Ignored` rows per product in the issues CSV and compare with the ignore count. A gap is recorded in the manifest as a warning with the difference, not as a failure, because the two are measured at different moments and ignores can be project-scoped or path-scoped.
- Read-only: the collector issues only GET requests and never changes ignore state.
- Rate and scale handling: V1 calls use the shared client (retries on 429 and 5xx, `Retry-After`, per-call JSON logging). A per-collector deadline applies. Progress is checkpointed so a deadline stops cleanly with `incomplete` status.
- Output paths follow the existing scheme: `{product}/group/YYYY/MM/DD/{run_id}/ignores.raw.json` and `ignores.csv`. Per-target splitting is left to `add-per-target-multi-format-export`, which will reuse `target_id`.
- Fake Snyk API: new fabricated V1 ignores and Code policy routes, including entries with and without a reviewer, expired ignores, a 429, and an Org with Consistent Ignores disabled.
- Configuration: `IGNORES_ENABLED` (default `true`), `IGNORES_INCLUDE_EXPIRED` (default `true`), `IGNORES_APPROVAL_FROM_AUDIT_LOGS` (default `true`), `SNYK_API_VERSION_POLICIES`. Added to `.env.example` and `CONFIGURATION.md`.

## Capabilities

### New Capabilities

- `ignores-export`: Collector for Snyk Open Source and Snyk Code ignores: source selection, raw and normalised outputs, approval correlation with provenance, Export cross-check, per-Org failure isolation, deadline handling and empty-result behaviour.

### Modified Capabilities

- `snyk-api-client`: Add the V1 ignores and REST policies calls and their pinned version constant.
- `exporter-config`: Add `IGNORES_ENABLED`, `IGNORES_INCLUDE_EXPIRED`, `IGNORES_APPROVAL_FROM_AUDIT_LOGS`, and `SNYK_API_VERSION_POLICIES`.
- `exporter-cli`: Add `ignores` to the `--collectors` values (including the default set) and to `--dry-run` planning output.
- `run-manifest`: Add the ignores collector entry (source coverage, Consistent Ignores status, approval provenance counts, Export cross-check, warnings) and `source_path`/`source_sha256` lineage on derived ignore CSV entries.
- `fake-snyk-api`: Add fabricated V1 ignores and REST Code policy routes, including entries with and without a reviewer, expired ignores, 429 fault injection, and an Org with Consistent Ignores disabled.

## Impact

- **Code:** new `src/snyk/ignores_api.py` and `src/snyk/collectors/ignores.py`; updates to `src/snyk/versions.py`, `src/snyk/client.py` (V1 GET support), `src/config/settings.py`, `src/commands/export.py`, `src/common/manifest.py`, `src/integrations/paths.py`, and `scripts/fake_snyk_api.py`. Tests under `tests/` mirror each module.
- **Dependencies:** none. Reuses `httpx` and `tenacity`.
- **Prerequisites (must close before implementation starts):**
  - V-1: where reason, expiry, actor, date and reviewer live for each product.
  - V-2: whether Group audit-log events carry the approval action and where the reviewer appears (partly answered on 2026-12-14: Group scope includes child-Org events and the actor is a top-level `user_id`).
  - Token scopes needed for V1 ignores and Policies reads, and confirmation that Code Consistent Ignores is enabled in Ecolab's Group.
- **External systems:** read-only calls to Snyk (default `https://api.us.snyk.io`; configurable via `SNYK_API_BASE`). Nothing is written to Azure in this change (the Azure sink is a separate change).
- **Out of scope:** modifying or creating ignores, MTTR, per-target splitting or PDF output, weekly promotion, DAST/Container/IaC/Secrets, and pre-capture history (R1). Ignore history before the first run is limited to what the source still returns.
- **Not affected:** issues, audit-log and inventory collector behaviour, sink interface, Dockerfile, scheduling.
