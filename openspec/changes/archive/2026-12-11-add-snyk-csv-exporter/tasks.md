## 1. Pre-implementation checks

- [x] 1.1 Confirm the review decision on the optional config file format (YAML with PyYAML, or TOML with `tomllib`) and update the specs and design if it changes
- [x] 1.2 Read the published Snyk REST OpenAPI spec and record in `design.md`: the Export request `type` and attribute names, the `results[]` schema, the latest GA versions for Orgs, projects, targets and self, the `self` path, and project `expand=target` and `origins` support
- [x] 1.3 Record the documented Export issues column names (86) from docs.snyk.io in `design.md` for the fake server
- [x] 1.4 Confirm Snyk Open Source and Snyk Code scanning work for this repository (Snyk Code enabled for the org, CLI authenticated); if not, flag it before adding dependencies

## 2. Project setup

- [x] 2.1 `uv add httpx tenacity python-dotenv pydantic-settings` (plus `pyyaml` if YAML is kept); commit `pyproject.toml` and `uv.lock`
- [x] 2.2 Reserve an empty `azure` optional-dependency group in `pyproject.toml` and confirm `uv sync` still works
- [x] 2.3 Run a Snyk Open Source scan on `uv.lock`; stop and report if any high or critical issue appears
- [x] 2.4 Add `out/` and `state/` to `.gitignore`; add `!.env.example` to `.cursorignore`
- [x] 2.5 Add `.env.example` with every supported variable, placeholder values and one comment each

## 3. Common building blocks

- [x] 3.1 `src/common/run_id.py`: time-sortable UTC run id with random suffix; tests for format and ordering
- [x] 3.2 `src/common/logging.py`: JSON formatter and redaction filter (token, `Authorization`, secret values, exception text); tests including "token never appears in output"
- [x] 3.3 `src/common/state.py`: watermarks and export POST log with atomic replace; tests for read, write, missing file and corrupt file
- [x] 3.4 `src/common/csv_tools.py`: row counting with multi-line fields, safe slug, faithful split by column with conservation check; tests with multi-line fields and unsafe slugs
- [x] 3.5 `src/common/manifest.py`: manifest model, canonical config hash from non-secret settings, build and verify; tests for content, hash stability and secret absence

## 4. Configuration

- [x] 4.1 `src/config/settings.py`: pydantic-settings model with all variables from the specs and design, `SecretStr` token, list parsing, enum validation and Azure-only validation
- [x] 4.2 Custom source order: CLI kwargs, environment, `.env`, optional file, defaults; `src/config/yaml_source.py` (or TOML) that rejects secret keys
- [x] 4.3 Error formatting: one line per invalid variable naming it, never echoing values
- [x] 4.4 Tests: precedence for each pair of sources, missing required variables, invalid enum values, secret in the config file, redacted repr

## 5. Output sink and paths

- [x] 5.1 `src/integrations/paths.py`: path scheme in one module (product mapping, UTC date, scope, part numbering); tests including the UTC date rollover
- [x] 5.2 `src/integrations/sink.py`: `OutputSink` protocol, `WriteResult`, and manifest-last context that refuses writes after commit
- [x] 5.3 `src/integrations/local_sink.py`: exclusive-create writes, streaming sha256 and byte count, fsync, path-traversal guard; tests for collision, traversal, streaming and no-overwrite across two runs
- [x] 5.4 `src/integrations/azure_sink.py`: stub that validates settings and raises `NotImplementedError` naming the follow-up change; tests for valid and invalid settings

## 6. Snyk API client

- [x] 6.1 `src/snyk/versions.py`: version constants and overrides; tests
- [x] 6.2 `src/snyk/client.py`: base URLs, headers, explicit timeouts, per-call JSON log line with stripped query strings
- [x] 6.3 Retries with tenacity: backoff with jitter, `Retry-After`, no retry on other 4xx, POST-safe retry rule; tests with `httpx.MockTransport`
- [x] 6.4 Cursor pagination on `links.next` (absolute and relative); tests for multi-page and empty next
- [x] 6.5 Collector deadline helper; tests

## 7. Snyk endpoint wrappers

- [x] 7.1 `src/snyk/export_api.py`: start, job status, result and streaming download without `Authorization`; tests
- [x] 7.2 `src/snyk/audit_logs_api.py`: Group and Org search with window parameters and cursor; tests
- [x] 7.3 `src/snyk/inventory_api.py`: Orgs, projects (origin filter, `expand=target` when supported) and targets; tests

## 8. Collectors

- [x] 8.1 `src/snyk/collectors/issues.py`: one POST per product, budget guard, poll with retry-once, multi-file results, unmodified download, completeness check
- [x] 8.2 Issues `--split-by-org`: derived per-Org files after the original is stored, slug map, conservation check
- [x] 8.3 Issues tests: happy path, ERRORED then retry, fails twice, poll timeout, multi-file, row_count mismatch, budget reached, split conservation with multi-line fields
- [x] 8.4 `src/snyk/collectors/audit_logs.py`: Group scope, optional per-Org, watermarks, raw JSON array, flattened CSV, actor detection, empty window
- [x] 8.5 Audit-log tests: pagination, first-run lookback, watermark advances only after write, empty window, actor found and not found, one Org failing
- [x] 8.6 `src/snyk/collectors/inventory.py`: thread-pool fetch with concurrency limit, per-Org failure isolation, three CSVs
- [x] 8.7 Inventory tests: pagination, Org allow list, zero-issue project, concurrency limit, one Org failing

## 9. Commands and entry point

- [x] 9.1 `src/main.py`: subcommands, global `--config` and `--log-level`, argparse error exits 1, top-level error mapping to exit codes; update `tests/test_main.py`
- [x] 9.2 `src/commands/export.py`: collector selection, dry run (no calls, no writes, no state), run with isolation and deadlines, manifest written last, exit 0 or 2, Azure sink fails fast before any Snyk call
- [x] 9.3 `src/commands/verify_manifest.py`: recompute and compare, report mismatches and missing files, exit 0 or 1, no token needed
- [x] 9.4 `src/commands/check_config.py`: print resolved non-secret settings and sources; online self call unless `--offline`; region-mismatch message on 401
- [x] 9.5 Tests for each command, including exit codes 0, 1 and 2 and dry run with a transport that fails on any request

## 10. Fake Snyk API

- [x] 10.1 `scripts/fake_snyk_api.py`: stdlib threading server on `127.0.0.1`, all routes from the spec, fabricated seeded data, 401 without a token
- [x] 10.2 Fault switches: error first, multi-file, row_count mismatch, 429 with `Retry-After`, one Org failing, audit-log failure
- [x] 10.3 `tests/scripts/test_fake_snyk_api.py`: routes, pagination, multi-line field, fault switches; pytest fixture on a free port in `tests/conftest.py`

## 11. End-to-end and acceptance

- [x] 11.1 End-to-end test: `export` against the fake server into a temp directory, then `verify-manifest` passes (acceptance 1)
- [x] 11.2 End-to-end test: change one byte of a stored file and `verify-manifest` fails (acceptance 2)
- [x] 11.3 End-to-end test: two exports into the same directory produce two run directories and no overwrite (acceptance 3)
- [x] 11.4 End-to-end test: audit-log failure switch gives exit 2 and an `incomplete` manifest with the other files written (acceptance 4)
- [x] 11.5 End-to-end test: `OUTPUT_SINK=azure` exits 1 with the not-implemented message after validating its settings (acceptance 6)
- [x] 11.6 Run the full suite with `uv run pytest` and confirm no test reaches a non-loopback host

## 12. Documentation

- [x] 12.1 CONFIGURATION.md: every variable, precedence, the optional file, commands and flags, exit codes, state and output directories, and the note that `.venv` is the uv environment, not a secret store
- [x] 12.2 README: what the exporter does, a quick start against the fake server, and a link to CONFIGURATION.md
- [x] 12.3 Fill in `design.md` open questions resolved during implementation

## 13. Security checks

- [x] 13.1 Snyk Open Source scan on the final `uv.lock`: no high or critical issues (one high, SNYK-PYTHON-HTTPX-23352778, accepted in `.snyk` and recorded in design.md)
- [x] 13.2 Snyk Code scan on `src/` and `scripts/`: fix any new issues and rescan until clean
- [x] 13.3 Check that no test, fixture, log or doc contains a real token or customer data

## 14. Live verification (needs a human with a real token)

- [x] 14.1 With a real Group-level token in `.env`, run `check-config`, then `export --collectors issues,audit-logs` against SNYK-US-02 (acceptance 5) *(run `20261214T152631Z-0c2930` on 2026-12-14; check-config accepted the Group Admin key)*
- [x] 14.2 Record each VERIFY finding in `design.md` under "Live verification findings", with no tokens or customer data, and raise follow-up changes for anything that changes the specs *(recorded 2026-12-14; follow-up change `fix-export-poll-303-and-audit-items` archived)*

## 15. Archive

- [x] 15.1 Merge `openspec/specs/` only when archiving: do **not** copy or merge `openspec/changes/add-snyk-csv-exporter/specs/*.md` into `openspec/specs/` during implementation; run `openspec archive add-snyk-csv-exporter` (or project equivalent) to fold deltas into canonical specs *(archived 2026-12-11)*
