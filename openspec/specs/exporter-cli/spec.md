# exporter-cli Specification

## Purpose
The export, verify-manifest, and check-config CLI commands, --dry-run, and the exit code contract.

## Requirements

### Requirement: Global options
The root parser SHALL accept `--config <path>` (the YAML file; default `config/audit_keeper.yaml`) and `--log-level`, which apply to every subcommand. Running with no subcommand SHALL print usage and exit 1.

#### Scenario: Explicit config path
- **WHEN** `--config ./custom.yaml check-config --offline` is run and the file sets `output_dir: ./custom-out`
- **THEN** the resolved output directory is `./custom-out`

#### Scenario: Explicit config path missing
- **WHEN** `--config ./missing.yaml` is given and the file does not exist
- **THEN** the command exits 1 with a message naming the path

#### Scenario: No subcommand
- **WHEN** the program runs with no arguments
- **THEN** usage is printed and the exit code is 1

### Requirement: Export command
The system SHALL provide `export` with options `--collectors` (a comma-separated subset of `issues`, `audit-logs`, `inventory`, and `ignores`, default all four), `--dry-run`, `--split-by-org`, `--out` (output directory override) and `--run-id` (an override for testing). Every run SHALL use one run id, generated when `--run-id` is not given. Collectors SHALL run independently, so a failure in one does not stop the others.

#### Scenario: Default runs all collectors
- **WHEN** `export` is run without `--collectors`
- **THEN** the `issues`, `audit-logs`, `inventory`, and `ignores` collectors all run (respecting `IGNORES_ENABLED`) and the manifest lists all selected collectors

#### Scenario: Subset of collectors
- **WHEN** `export --collectors ignores` is run
- **THEN** only the `ignores` collector runs, and the manifest lists only that collector

#### Scenario: Unknown collector name
- **WHEN** `export --collectors issues,containers` is run
- **THEN** the command exits 1 with a message naming `containers` as unknown and listing the valid names (`issues`, `audit-logs`, `inventory`, `ignores`)

#### Scenario: One collector fails, others complete
- **WHEN** the `ignores` or `audit-logs` collector raises an error and the other collectors succeed
- **THEN** the other collectors' files are written, the manifest status is `incomplete`, the failing collector is marked `failed` with an error summary, and the exit code is 2

### Requirement: Dry run
`export --dry-run` SHALL validate configuration, resolve the collector plan and the output paths the run would use (including `ignores.raw.json` and `ignores.csv` per product when `ignores` is selected), and print them. It SHALL make no network calls and write no files, including state files.

#### Scenario: Dry run makes no calls and writes nothing
- **WHEN** `export --dry-run` runs with a valid configuration and an HTTP transport that fails on any request
- **THEN** the exit code is 0, no request is attempted, and the output and state directories are unchanged

#### Scenario: Dry run shows the plan
- **WHEN** `export --dry-run --split-by-org` runs
- **THEN** the output lists each collector (including `ignores`), each product, the run id, the manifest path and the path patterns for the Group, ignores, and per-Org files

#### Scenario: Dry run still validates configuration
- **WHEN** `export --dry-run` runs with `SNYK_GROUP_ID` unset
- **THEN** the exit code is 1

### Requirement: Verify manifest command
The system SHALL provide `verify-manifest <path>` with an optional `--root` (default `OUTPUT_DIR`). For every file the manifest lists, it SHALL recompute sha256 and byte size from the stored file and compare them with the manifest. It SHALL report every mismatch and missing file, exit 0 when all files match, and exit 1 otherwise. It SHALL NOT need a Snyk token.

#### Scenario: Untouched run verifies
- **WHEN** `verify-manifest` runs on the manifest of a completed run whose files are unchanged
- **THEN** the exit code is 0 and the report lists each file as matching

#### Scenario: Modified file detected
- **WHEN** one byte of any listed file is changed after the run
- **THEN** the exit code is 1 and the report names that file with the expected and actual sha256

#### Scenario: Missing file detected
- **WHEN** a listed file is deleted
- **THEN** the exit code is 1 and the report names the missing file

#### Scenario: Works without a token
- **WHEN** `SNYK_TOKEN` and `SNYK_GROUP_ID` are unset
- **THEN** `verify-manifest` still runs

### Requirement: Check config command
The system SHALL provide `check-config` with an optional `--offline`. It SHALL validate configuration and print the resolved non-secret settings and the source of each. Unless `--offline` is given, it SHALL call the API self endpoint once to confirm the token is valid for the configured region, and report success or the HTTP status without printing the token.

#### Scenario: Offline check
- **WHEN** `check-config --offline` runs with a valid configuration
- **THEN** the exit code is 0 and no request is made

#### Scenario: Online check with a valid token
- **WHEN** `check-config` runs against an API that returns 200 for the self endpoint
- **THEN** the exit code is 0 and the output confirms the token and base URL

#### Scenario: Online check with a rejected token
- **WHEN** the self endpoint returns 401
- **THEN** the exit code is 1 and the message says the token was rejected for that base URL, a likely region mismatch or invalid token

### Requirement: Exit code contract
The system SHALL exit 0 when a run completes with every collector successful, 2 when a run completes with one or more collectors failed, and 1 for configuration errors, invalid arguments and fatal errors. Invalid command-line arguments SHALL exit 1, not the argparse default of 2, so that 2 always means an incomplete run.

#### Scenario: Complete run
- **WHEN** all selected collectors succeed
- **THEN** the exit code is 0 and the manifest status is `complete`

#### Scenario: Invalid argument
- **WHEN** `export --no-such-flag` is run
- **THEN** the exit code is 1 and usage is printed

#### Scenario: Fatal error before collectors run
- **WHEN** the output sink cannot be created
- **THEN** the exit code is 1
