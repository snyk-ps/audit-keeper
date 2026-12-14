## Context

Audit Keeper is a scaffold: Python 3.12, uv, `src/` layout with an argparse entry point (`src/main.py`), empty packages `commands`, `common`, `config`, `integrations` and `snyk`, pytest, and a multi-stage Dockerfile. There is no application behavior yet and `openspec/specs/` is empty.

Ecolab needs SOC 2 Type II evidence that Snyk cannot keep itself. Snyk shows current state only, and audit logs are retained for 90 days. The Ecolab tenant is SNYK-US-02 (`https://api.us.snyk.io`; tokens are region-bound), with 350+ Orgs and 14K+ projects. v1 scope is Snyk Code and Snyk Open Source, SCM-origin projects (Azure Repos, GitHub), CSV output. Ecolab will operate the job itself in ADO or GitHub Actions later; Snyk builds it. The background research is in the engagement notes `07-solution-design-python.md` and `08-api-deep-dive-export-results-audit.md` (outside this repository).

Constraints from `.cursor/rules/guidelines.mdc`: argparse for the CLI, secrets from environment only and never logged, PEP 8 and PEP 257, standard library first, uv for dependencies, a unit test for every public and protected function, tests mirroring `src/` paths, and Snyk Open Source and Snyk Code scans before merge.

## Goals / Non-Goals

**Goals:**
- Export Snyk Code and Snyk Open Source issues for one Group to CSV, stored byte-for-byte as returned.
- Export Group audit logs (and optionally each Org) incrementally, as raw JSON plus a flattened CSV.
- Export an Orgs, projects and targets inventory snapshot to CSV.
- Write a manifest with sha256, bytes, row counts, API versions, windows and collector status, and verify it later.
- Route all writes through an `OutputSink`, with a working `LocalSink` and an `AzureBlobSink` stub.
- Configure from `.env` and the environment without committing secrets.
- Run and test end to end with no token, against a local fake API.

**Non-Goals:**
- Azure upload (stub only), scheduling, pipeline or container packaging changes, alerting.
- Ignores, MTTR, DAST, Container, IaC, Secrets, SBOM, Kibana, PDF.
- Splitting by repository or target. Only the optional derived split by Org is in scope.
- Any change to rows in the original Export CSV.

## Decisions

### Module layout

```
src/main.py                      argparse root; dispatches to commands; maps errors to exit codes
src/commands/export.py           export command: plan, dry run, run collectors, write manifest
src/commands/verify_manifest.py  verify-manifest command
src/commands/check_config.py     check-config command
src/config/settings.py           pydantic-settings model, sources, precedence, validation
src/config/yaml_source.py        optional YAML source; rejects secret keys
src/common/logging.py            JSON log formatter and redaction filter
src/common/run_id.py             time-sortable run id
src/common/state.py              STATE_DIR store: watermarks and export POST log (atomic replace)
src/common/csv_tools.py          row counting, faithful split by column, safe slug
src/common/manifest.py           manifest model, config hash, build and verify
src/snyk/versions.py             API version constants and overrides
src/snyk/client.py               httpx client, headers, retries, pagination, per-call logging
src/snyk/export_api.py           start, poll, result, download
src/snyk/audit_logs_api.py       Group and Org audit-log search
src/snyk/inventory_api.py        Orgs, projects, targets
src/snyk/collectors/issues.py    issues collector (budget guard, completeness, split)
src/snyk/collectors/audit_logs.py
src/snyk/collectors/inventory.py
src/integrations/sink.py         OutputSink protocol, WriteResult, manifest context
src/integrations/local_sink.py   LocalSink
src/integrations/azure_sink.py   AzureBlobSink stub
src/integrations/paths.py        output path scheme
scripts/fake_snyk_api.py         stdlib fake server with fault switches
```

Collectors live under `src/snyk/collectors/` because they speak only to Snyk. Each collector returns a `CollectorResult` (status, error summary, window, file entries, extras), so the command layer builds the manifest without knowing collector internals. Alternative: a top-level `src/collectors/` package. Rejected because CONTRIBUTING.md defines `src/snyk/` as the home for Snyk-specific code.

### Configuration: pydantic-settings with a custom source order

`pydantic-settings` provides the environment and `.env` sources (it uses python-dotenv) plus `settings_customise_sources`, which fixes the order: init kwargs from CLI flags, then the environment, then `.env`, then YAML, then field defaults. The token is a `SecretStr`. Validation errors are reformatted into one line per variable ("SNYK_GROUP_ID: missing"), never echoing input values; pydantic's default error text includes the input, so it is not printed as-is.

python-dotenv stays a direct dependency, because the brief names it and pydantic-settings needs it for `.env`.

Alternative: hand-rolled `os.environ` parsing with the standard library. Rejected because precedence, typed parsing and clear errors for about 20 variables would mean more code to test than the dependency costs.

### YAML config needs PyYAML

The brief asks for an optional YAML file, which the standard library cannot read. This design adds **PyYAML** (via pydantic-settings' YAML source), which is not in the brief's dependency list. Alternative: TOML through the standard library `tomllib`, which needs no new dependency. **Needs a decision at review:** keep YAML and add PyYAML, or switch the optional file to `config/audit_keeper.toml`. The specs say YAML.

### Additional tuning variables

The brief asks for several settings to be configurable without naming them. Proposed names and defaults:

| Variable | Default | Purpose |
|---|---|---|
| `HTTP_CONNECT_TIMEOUT_SECONDS` | 10 | Per-request connect timeout |
| `HTTP_READ_TIMEOUT_SECONDS` | 60 | Per-request read timeout (also bounds each download chunk) |
| `HTTP_MAX_ATTEMPTS` | 5 | Retry attempts for 429, 5xx and timeouts |
| `COLLECTOR_TIMEOUT_SECONDS` | 3600 | Overall limit per collector |
| `EXPORT_POLL_INTERVAL_SECONDS` | 10 | Poll interval, clamped to 5 to 30 |
| `EXPORT_POLL_TIMEOUT_SECONDS` | 2700 | Give up on one export job after this long |
| `EXPORT_POST_LIMIT_PER_HOUR` | 20 | Budget guard ceiling (lower only, never raise above 20) |
| `AUDIT_LOG_LOOKBACK_DAYS` | 90 | First-run lookback |
| `AUDIT_LOG_INCLUDE_ORGS` | false | Also query each Org |
| `INVENTORY_CONCURRENCY` | 5 | Concurrent Org fetches |
| `SNYK_API_VERSION_<NAME>` | see versions | Override one endpoint's version |

### API versions

`src/snyk/versions.py` holds Export `2024-10-15` and Audit Logs `2024-04-29`, both GA per the engagement research. Orgs, projects, targets and self are pinned to the latest GA version in the published OpenAPI spec, checked as the first implementation task and recorded here before coding. Each is overridable with `SNYK_API_VERSION_<NAME>`.

### HTTP client: sync httpx with a thread pool

One `httpx.Client` per run, with explicit timeouts. tenacity wraps each request: `wait_random_exponential` with a cap, `stop_after_attempt`, retrying on 429, 5xx and transport timeouts. A custom wait honours `Retry-After` (seconds or HTTP date) as the minimum. Export start POSTs retry only when the response proves no job was created (429 or a 5xx response); a read timeout after the POST is sent is not retried, and it counts against the budget.

Inventory concurrency uses `concurrent.futures.ThreadPoolExecutor(max_workers=INVENTORY_CONCURRENCY)` sharing the client, which is thread-safe. Alternative: `httpx.AsyncClient` with asyncio. Rejected for v1 because the rest of the job is sequential and sync code is simpler to test. Concurrency is I/O-bound and 5 workers is small.

Collector time limits: a collector runs under a deadline object it checks between requests and polls, not a killed thread. A blocked request is bounded by the read timeout, so a collector can overrun its deadline by at most one request timeout.

### Logging and redaction

Standard library `logging` with a JSON formatter (no structlog, per the standard-library-first rule). A redaction filter on the root handler replaces the token value and any `Authorization` header value with `[REDACTED]` in the message, the args and the exception text. The client never logs bodies, and logs signed URLs as host plus path only. A unit test runs a mock export at DEBUG level and asserts the token string is absent from captured output.

### Export collector details

- Start body (shape to confirm in the spec): `{"data": {"type": "<VERIFY>", "attributes": {"dataset": "issues", "formats": ["csv"], "filters": {...}}}}`.
- Poll with the configured interval, capped by the poll timeout; `ERRORED` and `ERROR` both mean failure; restart once.
- `results[]` handling accepts entries that carry a URL under a small set of candidate keys (for example `url`, `file_url`, `link`); the exact key is VERIFY. Unknown shapes fail with the entry's keys in the message.
- Download streams with `client.stream("GET", url)` without the `Authorization` header, through `sink.write(path, stream)`, so sha256 and bytes are computed while the bytes are written.
- The completeness count re-reads the stored file with `csv.reader` in text mode with `newline=""`, so quoted multi-line fields count once.

### Budget guard and state

`STATE_DIR/export_posts.json` holds the POST timestamps of the last 60 minutes. Each update writes a temporary file then calls `os.replace`, so a crash never leaves partial JSON. `STATE_DIR/watermarks.json` holds `{scope: to}`. State is local and mutable, separate from the immutable output. Pipeline runners are ephemeral, so durable state is a follow-up decision (see Risks).

### Faithful split by Org

The split reads the stored original with `csv.reader` and writes rows with `csv.writer` using the dialect detected from the original (delimiter, quote character, line terminator). Because a rewrite can change quoting (for example quoting fields the original did not quote), the guarantee is field-level: re-reading a derived file gives field values identical to the source rows, header and column order are identical, and multi-line values are preserved. Byte identity is required only for the original, which is never rewritten. `QUOTE_MINIMAL` is the default; a test compares the parsed fields. Slugs keep `[A-Za-z0-9_-]`, replace other characters with `-`, and fall back to `org-<ORG_PUBLIC_ID>` when the result is empty or collides.

### Audit-log raw JSON

"Raw pages concatenated" is not valid JSON. `audit_log.json` is written as `[` + page1 + `,` + page2 + ... + `]` from the response bytes, which keeps each page byte-for-byte and keeps the file valid JSON. Alternative: JSON Lines. Rejected because a page body can contain newlines.

### Inventory columns

- `orgs.csv`: `org_id, name, slug, group_id, created, in_scope`
- `projects.csv`: `project_id, org_id, name, type, origin, status, target_id, target_reference, target_file, created, business_criticality, lifecycle, environment, tags`
- `targets.csv`: `target_id, org_id, display_name, url, is_private, created`

List-valued attributes are written as compact JSON. Exact attribute availability is VERIFY against the pinned versions.

### Output sink

`OutputSink` is a `typing.Protocol`. `LocalSink` opens files with mode `"xb"`, resolves every path and checks it stays under `OUTPUT_DIR`, and fsyncs files before reporting success, so the watermark only advances after a durable write. The manifest context tracks written files and writes the manifest last; later writes are refused.

`AzureBlobSink` (stub) validates settings and raises `NotImplementedError("Azure delivery is not implemented yet; see the follow-up change add-azure-blob-sink")`. The planned behavior in the follow-up: `DefaultAzureCredential`; upload with overwrite disabled (`If-None-Match: *`); blob metadata `run_id` and `sha256`; a write-only identity (no delete, no overwrite) with WORM enforced by the container policy; manifest uploaded last. `pyproject.toml` reserves an empty `azure` extra; the Azure SDK packages are added there in that change, after a Snyk scan.

### Manifest and verify-manifest

Manifest paths are relative to the sink root. `verify-manifest <path> --root <dir>` defaults `--root` to `OUTPUT_DIR` and recomputes sha256 and bytes for each listed file. It exits 0 on a full match and 1 otherwise. The manifest itself is not self-hashed in v1; the follow-up can add a detached hash or signature (see Risks).

### Exit codes and argparse

argparse exits 2 on invalid arguments, which would collide with "2 = incomplete". `src/main.py` uses an `ArgumentParser` subclass whose `error()` prints usage and exits 1.

### Fake server

`scripts/fake_snyk_api.py` uses `http.server.ThreadingHTTPServer`. Fault switches are set by CLI flags when run by hand and by constructor arguments in the test fixture. Synthetic data is seeded so runs are repeatable. The issues CSV uses the documented Export column names; the full list of 86 is taken from the docs.snyk.io Export columns page during implementation. If fewer columns can be confirmed, the fake uses the confirmed set and the design records the gap.

The end-to-end test starts the server on `127.0.0.1` with port 0. That is loopback only, consistent with "no network" in the default suite. All other tests use `httpx.MockTransport`.

## Risks / Trade-offs

- [Unverified API shapes: Export `type`, `results[]`, filter strings, actor field] → Build to the spec with defensive parsing, record findings from the live run below, and keep each assumption in one place.
- [Ephemeral pipeline runners lose `STATE_DIR` (watermark and POST log)] → Out of scope for v1. Record that the follow-up must move state to a durable store (for example a non-WORM blob or table) before scheduled operation. Until then the first run of a fresh runner looks back the full lookback period, which duplicates events but does not lose them.
- [Two runs at once could both pass the budget guard] → Accept for v1 (manual runs). Document as a known limitation; the scheduled version should serialise runs.
- [Rewritten split files may differ in quoting from the original] → Split files are labelled derived; the untouched original is the evidence of record; tests check field identity.
- [Manifest could be replaced together with the files] → v1 detects accidental change, not deliberate tampering by someone with write access. WORM storage and an optional signed manifest are follow-ups.
- [New dependencies add supply-chain risk] → Five packages scanned with Snyk Open Source on 2026-12-07 (`snyk test --file=uv.lock --package-manager=uv`). One high finding, accepted for v1. Snyk Code on `src/` and `scripts/` is clean. Both are recorded under "Snyk findings" below.
- [`.cursorignore` hides `.env.*`] → Add `!.env.example` so the example stays visible to the editor agent; `.env` stays hidden.
- [Large exports (~300K rows) and full re-reads for counting and splitting] → Streaming reads, constant memory; measure on the live run.

## Migration Plan

New capability; nothing to migrate. Rollback is reverting the change. `out/` and `state/` are gitignored local folders and can be deleted.

## Decisions recorded at apply time

**Config file format: YAML, with PyYAML.** Applying this change without a review change keeps the format the specs already require. `tomllib` remains the fallback if PyYAML fails the Snyk scan.

**API facts read on 2026-11-06** from the published docs (docs.snyk.io Export reference and columns page, and the Export OpenAPI published alongside them). The official `rest-spec.json` download link on the reference index returned 404, so Orgs, projects, targets and self versions are the example version those reference pages currently show, `2026-03-25`, not a date read out of the spec file itself.

| Item | Finding |
| --- | --- |
| Export request `type` | `resource`. Documented POST body is `data.type = "resource"` and `data.attributes`. |
| Export attributes | Required: `dataset`, `formats` (only `csv`). Optional: `columns`, `url_expiration_seconds` (0 to 3600, default 3600), `filters`. |
| Filters used | `product_name[]`, `project_origin[]`, `issue_status[]` (Open, Resolved, Ignored), `orgs[]` (uuids), `introduced.from` / `introduced.to`. A date filter is required. |
| Job status | `PENDING`, `STARTED`, `FINISHED`, `ERRORED`. Result status is `PENDING`, `FINISHED`, `ERRORED`. Also treat `ERROR`, which the older docs used. |
| `results[]` | Spec type is an untyped object array. No URL field is declared. The downloader accepts `url`, `file_url`, `download_url`, `href` or `link`, and fails with the entry's keys otherwise. Still VERIFY on a live call. |
| Versions pinned | Export `2024-10-15`. Audit logs `2024-04-29`. Orgs, projects, targets and self `2026-03-25` (current reference example; overridable). |
| `self` | `GET /rest/self`. Returns `data.type = user`. A wrong-region token is a 401. |
| Projects | `origins` is a documented string-array filter. `expand` is a documented enum array ("expand relationships"). The rendered page did not list the enum values, so `expand=target` stays VERIFY and is sent because the 2026-10-14 spec reading included it. |
| Issues columns | 86 unique names on the columns page, rendered there in lower case. Request examples and this change use the upper-case form (`ORG_PUBLIC_ID`). The list is in `scripts/fake_snyk_api.py`. |

## Snyk findings

- **2026-12-07, Open Source, `uv.lock`:** `SNYK-PYTHON-HTTPX-23352778` (CVE-2026-142228, CWE-409 Data Amplification, high) in `httpx` 0.28.1. Snyk lists no fixed version, and the finding is neither upgradable nor patchable. The project owner accepted it for v1. The ignore lives in `.snyk`, with reason, created date, and expiry `2027-03-07`. Revisit before the expiry or when a fixed httpx ships. Rescan after any dependency change.
- **2026-12-07, Snyk Code, `src/` and `scripts/`:** 0 issues at any severity (`snyk code test`, org `aperture-science-default`, approved by the project owner as the test org). Org `14a614e5-fe55-4865-907a-cc05033b346d` still returned 403 `SNYK-CODE-0005` after Snyk Code was enabled in the UI. Rescan in the delivery org before handover.

## Open Questions

Implementation did not answer questions 1–6 or 8. Those stay VERIFY until a live call. Question 7 is answered from the docs, with a live 200 still required. Question 9 is answered except for the `expand=target` enum. Question 10 was decided at apply time. Findings from a real token go in the next section, not here.

1. Export request: the JSON:API `type` value and exact attribute names; the shape of `results[]` and whether large exports return several files.
2. Exact `product_name` strings (`Snyk Code`, `Snyk Open Source`) and `project_origin` strings (for example `github`, `azure-repos`), and how ADO or GitHub Actions pipeline scans are labelled.
3. Whether an audit-log item carries the actor, and where (top level or inside `content`).
4. Whether Group audit-log search includes child-Org events, or per-Org calls are needed.
5. Service-account permissions needed: `group.report.read`, `group.audit.read`, `org.audit_log.read` (per-Org logs), `group.issues.read` (if used), plus whatever the inventory endpoints require.
6. Whether `ASSET_ID` identifies the repository, for the later target split.
7. Resolved from the docs on 2026-11-06: `GET /rest/self`, example version `2026-03-25`. A live 200 is still part of acceptance criterion 5.
8. Whether `introduced.from` alone is accepted or `introduced.to` is also required.
9. `origins` is documented. Versions are pinned to the reference example `2026-03-25` (see above). Whether the `expand` enum includes `target` is still VERIFY.
10. Resolved at apply time: YAML with PyYAML.

## Live verification findings

Acceptance criterion 5 was run on 2026-12-14 with a Group Admin key against the Aperture Science test Group. The run used `SNYK_API_BASE=https://api.snyk.io`, which is the region the test key was issued for. Acceptance 5 names SNYK-US-02 (`https://api.us.snyk.io`), so this is a region mismatch that still needs to be confirmed. Run IDs below are in `out/manifests/` and are not reproduced here. Only labels and counts are recorded, with no tokens, identifiers, or finding content.

Context: the first live attempt on 2026-12-11 (`20261211T180401Z-6bbf15`) ran with a valid key and failed in two places. The issues collector hit HTTP `303` on job polling, and the audit-log collector flattened zero events. The fix is recorded in `openspec/changes/archive/2026-12-14-fix-export-poll-303-and-audit-items/`. The results below come from `20261214T152631Z-0c2930` (issues and audit-logs, after the fix) and `20261214T164736Z-d80286` (inventory).

| # | Question | Finding (2026-12-14) |
|---|---|---|
| 1 | Export request type, attributes, `results[]` shape, multi-file | `type` and `formats: ["csv"]` accepted. Each product returned several result files, for example 2 parts per product. Poll completes with `200` (running) then `303` with an empty body. Result fetch returns `row_count` and `results[]`. The URL key name is not logged, so it remains open. |
| 2 | `product_name` and `project_origin` strings | `Snyk Code` and `Snyk Open Source` accepted. `project_origin` values in the sample are `github` and `github-cloud-app`. Azure Repos, GitHub Enterprise, BitBucket, and CLI/pipeline labels were not in this Group. Open. |
| 3 | Actor location in audit items | Items are flat objects. `user_id` is top level and is present on 299 of 1,299 events. No `content` object in the sample carried an actor key. |
| 4 | Group search includes child-Org events | Yes. 1,285 of 1,299 Group events carry an `org_id`. Per-Org calls were not exercised live. |
| 5 | Permissions | An Org-level key returned 403 for export and audit-log endpoints, and a Group Admin key returned 200 for all of them. `GET /orgs` and `/self` returned 200 with both keys. |
| 6 | `ASSET_ID` identifies the repository | No. The value is a 32-character identifier that matches no inventory project or target. Use `PROJECT_PUBLIC_ID` instead: it matches inventory `project_id` for 22 of 22 projects in the sample, which map to 8 targets through `target_id`. |
| 7 | `GET /rest/self` returns 200 | Yes. `check-config` returned `token accepted`. |
| 8 | `introduced.from` alone is accepted | Yes. The export ran with only `introduced.from`, with no `introduced.to`. |
| 9 | `expand=target` in the projects call | Accepted (200) on 2026-12-07 and again in the 2026-12-14 inventory run. The `expand` enum is not fully documented. |
| 10 | Config file format | Decided at apply time (YAML). Not affected by the live run. |

Other observations:

- The export header has 88 uppercase columns: the 86 documented here plus `PROJECT_DELETED_AT` and `GROUP_DELETED_AT`. Column order differs from the documented order. Downstream code must read headers by name, not by position.
- Status values seen with default filters are `Open` (1,512 rows) and `Resolved` (5 rows). No `Ignored` row appeared in the sample, so `Ignored` coverage is unconfirmed.
- Row counts matched `row_count` for every file (1,517 issue rows across 4 files).
- Native JSON export and the `results[]` URL key name are not yet verified. Both are tracked in `docs/GAP_AND_OPENSPEC_ROADMAP.md` under `V-3`.
- The audit-log Group window is 90 days. The watermark was reset before the 2026-12-14 run, and the pre-reset file is kept in `state/`.

Follow-up changes raised:

- `fix-export-poll-303-and-audit-items` (archived 2026-12-14): `303` poll completion, and `data.items` audit-log flattening.
- No further spec change is needed for the findings above. Remaining `V-3` and `V-4` items need a Group with ignored issues and with the Azure Repos, GitHub Enterprise, and BitBucket origins.
