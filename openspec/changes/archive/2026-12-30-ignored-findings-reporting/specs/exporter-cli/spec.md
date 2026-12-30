## MODIFIED Requirements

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
