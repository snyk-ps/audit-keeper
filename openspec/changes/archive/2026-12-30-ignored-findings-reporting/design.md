## Context

Audit Keeper currently exports three independent collectors against one Snyk Group: `issues` (Export API CSV per product), `audit-logs` (Group/Org search), and `inventory` (Orgs, projects, targets). The Export CSV includes an `ISSUE_STATUS` of `Ignored` and a `LAST_IGNORED` timestamp, but does not include the ignore reason, expiry, actor, or approval reviewer. Ecolab's SOC 2 Type II controls (P2-FR-2, D10; CC7 / CC8.1) require full ignore records and approval provenance for both **Snyk Open Source** and **Snyk Code** (where Ignore Approval Workflow is enabled).

This design introduces the `ignores` collector inside Audit Keeper's existing collector, sink, and manifest contracts, reusing `SnykClient` (retries, `Retry-After`, timeouts, structured per-call JSON logging), bounded concurrency (`INVENTORY_CONCURRENCY`), and the `RunWriter` manifest-last pattern.

## Goals / Non-Goals

**Goals:**
- Collect all ignored findings for **Snyk Open Source** (V1 per-project ignores) and **Snyk Code** (REST Org Policies / Consistent Ignores) using read-only `GET` requests.
- Store unmodified API responses in `ignores.raw.json` (evidence of record) and write a normalised `ignores.csv` (`derived: true`, with `source_path` and `source_sha256`) per product under `{product}/group/YYYY/MM/DD/{run_id}/`.
- Record approval status, approver identity, approval timestamp, and explicit `approval_source` (`policy`, `v1`, `audit-log`, or `unavailable`) without ever inventing a value.
- Cross-check ignore counts against `Ignored` rows in the same run's Export CSV, recording any gap as a manifest warning rather than a collector failure.
- Isolate failures per Org, record Orgs with Consistent Ignores disabled without failing the collector, enforce per-collector deadlines with progress checkpointing, and produce header-only CSVs on empty results.

**Non-Goals:**
- Creating, updating, or deleting ignores (read-only collector).
- Per-target partitioning or JSON/PDF renditions (deferred to `add-per-target-multi-format-export`, which will reuse `target_id`).
- Azure Blob Storage delivery or non-WORM Azure state (handled by `add-azure-blob-sink-and-state`).
- Capturing ignore history from before the first run beyond what Snyk APIs still return (R1).
- Covering DAST, Container, IaC, or Secrets ignores.

## Decisions

### 1. Module layout and shared client V1 support
- **New modules:**
  - `src/snyk/ignores_api.py`: `fetch_project_ignores(client, org_id, project_id)` (V1 `GET /v1/org/{org_id}/project/{project_id}/ignores`) and `iter_org_ignore_policies(client, org_id)` (REST Policies paginated `GET` — exact path/filter/attributes are VERIFY before implementation).
  - `src/snyk/collectors/ignores.py`: `collect_ignores(...)` orchestrating Open Source and Code ignore collection, audit-log approval correlation, CSV normalisation, Export CSV cross-check, and manifest metadata.
- **Client updates (`src/snyk/client.py`, `src/snyk/versions.py`):**
  - Add `request_v1(method, path, params=None)` to `SnykClient` targeting `{SNYK_API_BASE}/v1` with `Authorization: token <SNYK_TOKEN>`, `Accept: application/json`, the same tenacity retry/backoff/`Retry-After` policy, timeouts, and structured per-call JSON logging (no `version` query parameter on V1).
  - Add `SNYK_API_VERSION_POLICIES` constant and config override in `src/snyk/versions.py` and `src/config/settings.py`.
- **Alternative considered:** Separate HTTP client for V1. Rejected so retries, redaction, timeouts, and structured logs stay in one place.

### 2. Reusing same-run inventory inputs and bounded concurrency
- **Decision:** When `inventory` runs in the same invocation, pass the resolved Org/project list (including `org_slug` and `target_id`) into `collect_ignores`. If `export --collectors ignores` runs standalone without `inventory`, `collect_ignores` fetches the filtered Org/project list via `inventory_api` directly using the same `SNYK_ORG_IDS` and `SNYK_PROJECT_ORIGINS` filters.
- **Concurrency & isolation:** Use `ThreadPoolExecutor(max_workers=INVENTORY_CONCURRENCY)` across projects/Orgs. Errors are caught per Org so one failing Org is recorded in the manifest error summary without aborting other Orgs.
- **Consistent Ignores disabled:** If the Code Policies endpoint signals that Consistent Ignores is disabled for an Org (exact HTTP status/error code is VERIFY — typically 403/404 with a specific feature-disabled error), record that Org under `consistent_ignores_disabled` in the manifest extras and do **not** mark the collector failed.

### 3. Raw evidence of record and derived normalised CSV
- **Paths (`src/integrations/paths.py`):**
  - `{product_dir}/group/YYYY/MM/DD/{run_id}/ignores.raw.json` (`derived: false`)
  - `{product_dir}/group/YYYY/MM/DD/{run_id}/ignores.csv` (`derived: true`, `source_path`, `source_sha256`)
  - `product_dir` reuses the existing mapping (`open-source`, `code`).
- **Raw JSON format:** A JSON array of envelope objects preserving each unmodified API response alongside its request scope (`org_id`, `project_id` where applicable) so auditors can trace every normalised row back to exact API bytes.
- **Normalised CSV columns (fixed order):**
  `product, org_id, org_slug, project_id, target_id, issue_id, issue_type, ignore_path, reason_type, reason, created_at, expires_at, ignored_by, ignored_by_email, disregard_if_fixable, approval_status, approved_by, approved_at, approval_source`
- **Expired ignores:** Controlled by `IGNORES_INCLUDE_EXPIRED` (default `true`). When `false`, rows whose `expires_at` is earlier than `started_at` (UTC) are excluded from `ignores.csv` (while `ignores.raw.json` still preserves the unmodified API response).
- **Empty results:** When a product has zero ignore rows, write `[]` to `ignores.raw.json` (or the empty raw pages) and a header-only `ignores.csv` (0 data rows), recording both in the manifest.

### 4. Explicit approval correlation and provenance
- **Precedence:**
  1. Source-native approval fields (`approval_status`, `approved_by`, `approved_at`) when present on the Code policy or V1 ignore record → `approval_source = "policy"` (or `"v1"`).
  2. When `approved_by` is absent and `IGNORES_APPROVAL_FROM_AUDIT_LOGS=true`: correlate against audit-log events (from the same run's `audit-logs` raw pages when available, or a bounded audit-log lookup) matching `org_id`, `project_id`, and event timestamp proximity to `created_at` (exact approval event name/payload is VERIFY under V-1/V-2). On an unambiguous match, set `approved_by`, `approved_at`, and `approval_source = "audit-log:<event_ref>"`.
  3. Otherwise leave `approved_by` and `approved_at` empty and set `approval_source = "unavailable"`. Never guess or fabricate a reviewer.
- **Manifest coverage:** Record per-product counts of rows by `approval_source` category (`source`, `audit-log`, `unavailable`) in the collector extras.

### 5. Export CSV cross-check
- **Decision:** When `issues` also ran in the same execution and wrote product CSVs, count rows with `ISSUE_STATUS == "Ignored"` per product and compare with the normalised ignore count. Record `{product: {export_ignored_rows, ignores_rows, delta}}` in the manifest; if `delta != 0`, append a human-readable warning under `warnings` without failing the collector.

### 6. Deadline handling and checkpointing
- **Decision:** Enforce the shared `Deadline(COLLECTOR_TIMEOUT_SECONDS)` between Org/project requests. Persist per-run progress checkpoints under `STATE_DIR` (non-secret Org/project completion state) so that if a deadline expires, completed work is accounted for, partial files written so far are recorded in the manifest, and the collector finishes cleanly with `status: "failed"` (`incomplete` run, exit code 2).

## Risks / Trade-offs

- **[Risk] V1 per-project ignores volume at Ecolab scale (14K+ projects across 350+ Orgs)** → Mitigation: Filter to configured `SNYK_PROJECT_ORIGINS` and Open Source project types before calling V1, bound concurrency via `INVENTORY_CONCURRENCY`, honour `Retry-After` on 429s, and enforce `COLLECTOR_TIMEOUT_SECONDS` with clean checkpointing.
- **[Risk] Approver identity unavailable in both Policies API and Audit Logs (R2 / V-1)** → Mitigation: Make `approval_source` explicit (`unavailable` when absent) and surface coverage counts in the manifest rather than silently omitting or guessing.
- **[Risk] Audit-log correlation ambiguity (multiple ignore approvals for the same project near the same timestamp)** → Mitigation: Match only on unambiguous criteria (`org_id`, `project_id`, issue/policy identifier if present, and tight timestamp window); leave `unavailable` on ambiguous matches.
- **[Risk] Consistent Ignores not enabled on some Orgs** → Mitigation: Detect feature-disabled responses per Org, record them in the manifest, and do not fail the collector.

## Open Questions (VERIFY before implementation)

1. **V-1 (Open Source & Code ignore/approval fields):** Exact REST Policies API path, query filters, pagination envelope, pinned API version (`SNYK_API_VERSION_POLICIES`), and attribute names for `reason`, `reason_type`, `expires_at`, `created_at`, `ignored_by`, `review`/approval status, and reviewer identity. Confirm exact V1 ignores response structure for path-scoped vs project-scoped ignores and expired entries.
2. **V-2 (Audit-log approval event shape):** Exact `event` name(s) and `content` keys emitted when an ignore is approved or rejected under Snyk's Ignore Approval Workflow (we already confirmed on `2026-12-14` that Group search includes child-Org events and `user_id` is top-level).
3. **Consistent Ignores disabled signal:** Exact HTTP status code and error code/payload returned by the Policies endpoint when Consistent Ignores is disabled for an Org.
4. **Token scopes:** Exact Group/Org permissions required for V1 ignores and REST Policies reads, and confirmation that Code Consistent Ignores is enabled in the target Group.

## Live verification findings (2026-12-30)

Verified against the Aperture Science test Group (`SNYK_API_BASE=https://api.snyk.io`, run `20261230T153024Z-c509ce`, exit 0, `verify-manifest` 9/9 matches) after creating one Open Source V1 ignore and one Snyk Code REST ignore policy:

- **V-1 — Open Source V1 ignores (`GET /v1/org/{org_id}/project/{project_id}/ignores`):** Returns 200 with `{issue_id: [{path: {ignoredBy: {id, name, email}, reasonType, reason, disregardIfFixable, created, expires}}]}`. Normalised cleanly into `open-source/.../ignores.csv` with `target_id` joined from inventory.
- **V-1 — Snyk Code REST Policies (`GET /rest/orgs/{org_id}/policies?version=2024-10-15&action_type=ignore`):** Returns 200 with JSON:API `data[]` items of `type: "policy"`. Confirmed attribute paths: `attributes.action.data.ignore_type`, `attributes.action.data.reason`, `attributes.action.data.expires`, `attributes.created_at`, `attributes.created_by.{id, name, email, actor_source}`, `attributes.review` (observed `"not-required"` when Ignore Approval Workflow is not required), and `attributes.conditions_group.conditions[]` (`field: "snyk/asset/finding/v1"`). All 3 Orgs in the test Group had Consistent Ignores enabled (200); the 403/404 feature-disabled path remains covered by unit/fake-API tests.
- **V-2 — Audit-log events (`GET /rest/groups/{group_id}/audit_logs/search`):** Confirmed `event: "org.project.ignore.create"` is emitted at Group scope with top-level `group_id`, `org_id`, `project_id`, `user_id`, `created`, and `content.{issueId, ignorePath, reason, reasonType, disregardIfFixable, created, expires, ignoredBy.id, source}`. Correlated cleanly into `approval_source: "audit-log:org.project.ignore.create@..."`. Dedicated reviewer-approval event names (e.g. when Ignore Approval Workflow requires a second-person approval) were not triggered because `review` was `"not-required"` on the test Group; the collector's correlation logic matches approval/ignore events by `org_id`, `project_id`, and timestamp and falls back to `approval_source: "unavailable"` when no unambiguous match exists.
- **Token scopes:** A Group Admin token succeeded (HTTP 200) for both V1 project ignores and REST Org Policies reads.
