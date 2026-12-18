# Configuration reference

Operator reference for Audit Keeper configuration, environment variables, and CLI flags. For installation and a fake-server walkthrough, see the [README](README.md).

`.venv` is the uv environment. It is not a secret store. Tokens belong in the process environment or in a gitignored `.env` file.

## Precedence

Highest source wins:

1. CLI flags (`--log-level`, `--out`)
2. Process environment
3. `.env` in the working directory, loaded by python-dotenv
4. Optional YAML file
5. Built-in defaults

A real environment variable overrides the same name in `.env`. Copy [`data/.env.example`](data/.env.example) to `.env` and fill in the placeholders. `.env` is gitignored. Only `.env.example` is committed.

## Configuration file

The optional file is `config/audit_keeper.yaml`. It is used when it exists. Pass `--config path` to choose another file; a missing file named with `--config` is an error and the message includes that path. A missing default file is ignored.

YAML keys use the same names as the environment variables, in lower case (`snyk_group_id`, `output_dir`). The file must not contain `snyk_token`, `token`, `authorization`, or `password`. The loader rejects those keys and does not print the value.

## Environment variables

`SNYK_TOKEN` is the only secret. It is never printed by `check-config`, logs, or the run manifest. List values are comma-separated.

| Variable | Secret | Default | Purpose |
| --- | --- | --- | --- |
| `SNYK_TOKEN` | yes | required | Snyk API token. Group export needs `group.report.read` and `group.audit.read`. Per-Org audit logs also need `org.audit_log.read`. |
| `SNYK_API_BASE` | no | `https://api.us.snyk.io` | Region host. REST calls use `{base}/rest`. Tests point this at the fake server. |
| `SNYK_GROUP_ID` | no | required | Group to export. |
| `SNYK_ORG_IDS` | no | empty (all Orgs) | Comma-separated Org allow list. |
| `SNYK_PRODUCTS` | no | `Snyk Code,Snyk Open Source` | Export `product_name` filter. Case-sensitive. One export job per product. |
| `SNYK_PROJECT_ORIGINS` | no | empty (no filter) | `project_origin` values, for example `github,azure-repos`. |
| `SNYK_ISSUE_STATUSES` | no | empty (all) | `Open`, `Resolved`, `Ignored`. |
| `SNYK_INTRODUCED_FROM` | no | `2015-01-01` | Required date filter so the export returns current issues. A date with no time is sent as midnight UTC. |
| `OUTPUT_SINK` | no | `local` | `local` or `azure`. |
| `OUTPUT_DIR` | no | `./out` | LocalSink root. Gitignored. |
| `STATE_DIR` | no | `./state` | Watermarks and the export POST budget. Gitignored. Lost on an ephemeral runner. |
| `AZURE_STORAGE_ACCOUNT_URL` | no | none | Required when `OUTPUT_SINK=azure`. Must start with `https://`. |
| `AZURE_CONTAINER` | no | none | Required when `OUTPUT_SINK=azure`. |
| `LOG_LEVEL` | no | `INFO` | `DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`. |
| `HTTP_CONNECT_TIMEOUT_SECONDS` | no | `10` | Connect timeout. |
| `HTTP_READ_TIMEOUT_SECONDS` | no | `60` | Read timeout. |
| `HTTP_MAX_ATTEMPTS` | no | `5` | Attempts for a retryable call, including the first. |
| `COLLECTOR_TIMEOUT_SECONDS` | no | `3600` | Deadline for one collector. |
| `EXPORT_POLL_INTERVAL_SECONDS` | no | `10` | Pause between export job polls. Must be 5 to 30. |
| `EXPORT_POLL_TIMEOUT_SECONDS` | no | `2700` | How long one export job may stay unfinished. |
| `EXPORT_POST_LIMIT_PER_HOUR` | no | `20` | Rolling-hour POST budget. Cannot be set above 20. |
| `AUDIT_LOG_LOOKBACK_DAYS` | no | `90` | First-run lookback when no watermark exists. |
| `AUDIT_LOG_INCLUDE_ORGS` | no | `false` | Also export each in-scope Org's audit log. |
| `INVENTORY_CONCURRENCY` | no | `5` | Parallel Org fetches. |
| `SNYK_API_VERSION_EXPORT` | no | `2024-10-15` | Export REST version. |
| `SNYK_API_VERSION_AUDIT_LOGS` | no | `2024-04-29` | Audit-log REST version. |
| `SNYK_API_VERSION_ORGS` | no | `2026-03-25` | Orgs REST version. |
| `SNYK_API_VERSION_PROJECTS` | no | `2026-03-25` | Projects REST version. |
| `SNYK_API_VERSION_TARGETS` | no | `2026-03-25` | Targets REST version. |
| `SNYK_API_VERSION_SELF` | no | `2026-03-25` | `GET /self` version. |

Invalid values fail before any collector runs. The message names each variable and the problem. It does not echo the value.

`OUTPUT_SINK=azure` checks the account URL and container, then exits 1 with a message that names the follow-up change `add-azure-blob-sink`. No collector and no Snyk call runs.

## CLI flags

Global flags apply to every command.

| Flag | Default | Purpose |
| --- | --- | --- |
| `--config PATH` | `config/audit_keeper.yaml`, optional | YAML file. Required to exist when this flag is set. |
| `--log-level LEVEL` | `LOG_LEVEL` | Override the log level for this process. |
| `--help` | | Print usage and exit 0. |

`export`:

| Flag | Default | Purpose |
| --- | --- | --- |
| `--collectors` | `issues,audit-logs,inventory` | Comma-separated subset. |
| `--dry-run` | off | Print the plan and exit 0. No network, no files, no state. |
| `--split-by-org` | off | After the original issue CSV is stored, write a derived file per Org. |
| `--out PATH` | `OUTPUT_DIR` | Override the output directory. |
| `--run-id ID` | generated | Use a fixed run id. Intended for tests. |

`verify-manifest PATH`:

| Flag | Default | Purpose |
| --- | --- | --- |
| `PATH` | required | Manifest file. |
| `--root PATH` | `./out` | Directory the manifest paths are relative to. |

`check-config`:

| Flag | Default | Purpose |
| --- | --- | --- |
| `--offline` | off | Validate only. Skip `GET /self`. |

## Commands

```bash
uv run python src/main.py export
uv run python src/main.py export --dry-run --split-by-org
uv run python src/main.py verify-manifest out/manifests/YYYY/MM/DD/<run_id>/manifest.json
uv run python src/main.py check-config
uv run python src/main.py check-config --offline
```

`verify-manifest` does not read `SNYK_TOKEN`. `check-config` prints each non-secret setting and the source that set it (`cli`, `environment`, `dotenv`, `yaml`, or `default`). The token line is `SNYK_TOKEN=set`. Unless `--offline`, it calls `GET {SNYK_API_BASE}/rest/self`. A 401 says the token was rejected for that base URL and may belong to another region. The token value is not printed.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | The command completed. For `export`, every selected collector succeeded. |
| 2 | `export` finished with one or more collectors failed. The manifest status is `incomplete`. Other collectors' files are kept. |
| 1 | Configuration error, usage error, or fatal error. Usage errors use 1 so that 2 always means an incomplete export. |

## Output and state

Files are written under `OUTPUT_DIR`. `run_id` is a UTC timestamp plus a short random suffix, so a second run never overwrites the first. Dates are the capture date in UTC.

```text
{product}/group/YYYY/MM/DD/{run_id}/issues.csv
{product}/{org_slug}/YYYY/MM/DD/{run_id}/issues.csv
audit-logs/{scope}/YYYY/MM/DD/{run_id}/audit_log.json
audit-logs/{scope}/YYYY/MM/DD/{run_id}/audit_log.csv
inventory/YYYY/MM/DD/{run_id}/orgs.csv
inventory/YYYY/MM/DD/{run_id}/projects.csv
inventory/YYYY/MM/DD/{run_id}/targets.csv
manifests/YYYY/MM/DD/{run_id}/manifest.json
```

`product` is `code` or `open-source`. A multi-file export uses `issues.part-001.csv` and so on. `scope` is `group` or `org-{org_id}`. Derived split files are not the evidence of record. The original CSV is stored unchanged.

`STATE_DIR` holds `watermarks.json` and `export_posts.json`. The audit-log watermark advances only after that scope's files are written. The export budget refuses a POST that would exceed 20 in the rolling hour and reports the next allowed time. Two processes sharing one state directory can both pass that check; v1 does not lock it.

## Logging

Logs are one JSON object per line on the `audit_keeper` logger. Each HTTP call logs the method, path, status, duration, run id, and attempt. Query strings are removed. Signed download URLs are logged as host and path only, and the download does not send `Authorization`. Response bodies are not logged. A configured secret of 8 or more characters is replaced with `[REDACTED]` in the message and in exception text.

## Error handling

A collector exception is recorded on that collector. The others still run, and the manifest is written last. `verify-manifest` prints `match`, `missing`, or `mismatch` for each file and exits 1 when any hash or size differs.
