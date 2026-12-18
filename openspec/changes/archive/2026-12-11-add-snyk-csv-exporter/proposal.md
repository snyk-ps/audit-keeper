## Why

The customer must show its SOC 2 Type II auditor point-in-time application-security evidence for the whole observation window. Snyk shows current state only, and audit logs are kept for just 90 days. Every week without a capture job leaves a gap the auditor can see. This change delivers the first working slice: a command-line exporter that pulls evidence from one Snyk Group and writes CSV files with an integrity manifest. It runs locally now and can deliver to Azure Blob Storage in a later change.

## What Changes

- New `export` command that runs three independent collectors against one Snyk Group:
  - **issues**: one Group-scope Export API job per product (Snyk Code, Snyk Open Source). The downloaded CSV is stored byte-for-byte as the evidence of record and checked against the API `row_count`. Optional `--split-by-org` writes derived per-Org files that are labelled as derived.
  - **audit-logs**: Group audit-log search (optionally each Org), incremental with a per-scope watermark. Raw JSON is kept alongside a flattened CSV.
  - **inventory**: Orgs, projects and targets snapshot to CSV, including projects with zero issues.
- New `verify-manifest` command that recomputes sha256 and sizes for every file a manifest lists and fails on any mismatch.
- New `check-config` command that validates configuration and, unless `--offline`, confirms the token and region with one call to the API.
- `--dry-run` on `export` prints the collector plan and output paths with no network calls and no file writes.
- Run manifest written last for every run: run id, tool version, times, status, per-collector status, a hash of the non-secret config, API versions, time windows, and per-file sha256, bytes and row counts.
- `OutputSink` interface with a working `LocalSink` that never overwrites, and an `AzureBlobSink` stub that validates its settings and then refuses to run.
- Configuration from CLI flags, process environment, a gitignored `.env`, an optional non-secret YAML file and defaults, in that order of precedence. `.env.example` is committed with placeholders only.
- Snyk HTTP client: region base URL, pinned API versions, retries with backoff on 429 and 5xx, cursor pagination, one structured log line per call, and token redaction.
- Local fake Snyk API (`scripts/fake_snyk_api.py`) with fabricated data, so the exporter can be run and tested end to end without a token.
- Exit codes: 0 complete, 2 incomplete (one or more collectors failed), 1 configuration or fatal error.
- New runtime dependencies: httpx, tenacity, python-dotenv, pydantic-settings (with pydantic), and PyYAML for the optional YAML file. An empty `azure` extra is reserved for the follow-up change.

## Capabilities

### New Capabilities

- `exporter-config`: Configuration sources and precedence, required and optional variables, validation that fails fast without echoing values, and secret redaction in logs.
- `exporter-cli`: The `export`, `verify-manifest` and `check-config` commands, `--dry-run`, and the exit code contract.
- `snyk-api-client`: Region-aware REST and V1 client with pinned versions, auth headers, retries, pagination, timeouts and structured per-call logging.
- `issues-export`: Export API collector for Snyk Code and Snyk Open Source issues: start, poll, fetch result, download unmodified, completeness check, POST budget guard, and the optional derived split by Org.
- `audit-log-export`: Group and optional per-Org audit-log collector with watermarks, raw JSON plus flattened CSV, and empty-window handling.
- `inventory-export`: Orgs, projects and targets snapshot with bounded concurrency and per-Org failure isolation.
- `output-sink`: The `OutputSink` interface, the no-overwrite `LocalSink`, the `AzureBlobSink` stub, and the output path scheme.
- `run-manifest`: Manifest content and integrity data, written last, with no secrets.
- `fake-snyk-api`: Local fake Snyk API server with fabricated data for demos and tests.

### Modified Capabilities

None. `openspec/specs/` is empty.

## Impact

- **Code:** `src/main.py` gains subcommands. New modules in `src/commands/`, `src/config/`, `src/snyk/`, `src/integrations/` and `src/common/`. New `scripts/fake_snyk_api.py`. Tests under `tests/` mirror each module.
- **Dependencies:** five new runtime packages in `pyproject.toml` and `uv.lock`. Each must pass a Snyk Open Source scan with no high or critical issues before merge.
- **Files and hygiene:** new `.env.example`. Optional `config/audit_keeper.yaml.example`. `.cursorignore` currently hides `.env.*`, which would also hide `.env.example`, so it gets an exception. `out/` and `state/` are added to `.gitignore`.
- **Docs:** README and CONFIGURATION.md cover variables, precedence, commands, exit codes, and the fact that `.venv` is the uv environment, not a secret store.
- **External systems:** read-only calls to Snyk at `https://api.us.snyk.io` (SNYK-US-02). Export POSTs are rate limited (20 per hour) and guarded. Nothing is written to Azure in this change.
- **Not affected:** Dockerfile, release workflow, scheduling and pipelines.
