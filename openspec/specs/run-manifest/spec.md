# run-manifest Specification

## Purpose
Manifest content and integrity data, written last, with no secrets.

## Requirements

### Requirement: Manifest content
Each run SHALL write one JSON manifest containing: `run_id`; `tool_version` read from `VERSION`; `started_at` and `finished_at` in UTC; `status` (`complete` or `incomplete`); for each selected collector, its `status` (`succeeded` or `failed`), an error summary when failed, and its time window; `config_hash`; the API versions used; and a `files` list. Each file entry SHALL have `path`, `sha256`, `bytes`, `rows`, `derived` and `collector`. Export file entries SHALL also have the API `row_count` and a `row_count_match` flag. The manifest SHALL also hold the Org slug map and split conservation result when `--split-by-org` is used, and the audit-log actor-found flag per scope.

#### Scenario: Complete run manifest
- **WHEN** all collectors succeed
- **THEN** the manifest status is `complete`, every collector is `succeeded`, and every written file appears with its sha256, bytes and rows

#### Scenario: Incomplete run manifest
- **WHEN** one collector fails
- **THEN** the manifest status is `incomplete` and that collector has status `failed` with an error summary

#### Scenario: Partial files of a failed collector are listed
- **WHEN** a collector writes some files and then fails
- **THEN** the files it wrote are listed in the manifest, so the stored bytes are accounted for

### Requirement: Config hash from non-secret settings only
`config_hash` SHALL be the sha256 of a canonical JSON serialisation (sorted keys) of the resolved non-secret settings that affect what is collected. It SHALL exclude every secret and SHALL NOT change when only the token changes.

#### Scenario: Token change does not change the hash
- **WHEN** two runs use identical settings and different tokens
- **THEN** their `config_hash` values are equal

#### Scenario: Filter change changes the hash
- **WHEN** two runs differ only in `SNYK_PROJECT_ORIGINS`
- **THEN** their `config_hash` values differ

### Requirement: No secrets in the manifest
The manifest SHALL NOT contain the token, any `Authorization` value, signed download URLs, or the value of any secret variable.

#### Scenario: Token absent
- **WHEN** a run uses a known test token
- **THEN** the manifest text does not contain that token

#### Scenario: Signed URLs absent
- **WHEN** export files were downloaded from signed URLs
- **THEN** the manifest does not contain those URLs or their query strings

### Requirement: Manifest written for every run that reaches the collectors
Once collectors have started, the manifest SHALL be written even when some collectors fail, so an incomplete run is stored and flagged, never dropped. It SHALL be written last.

#### Scenario: Manifest after a collector failure
- **WHEN** the issues collector fails and the others succeed
- **THEN** a manifest is written with status `incomplete` after all other files of the run
