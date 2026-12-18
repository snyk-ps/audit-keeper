# output-sink Specification

## Purpose
The OutputSink interface, the no-overwrite LocalSink, the AzureBlobSink stub, and the output path scheme.
## Requirements
### Requirement: OutputSink interface
The system SHALL define an `OutputSink` interface with `write(path, data, metadata) -> WriteResult`, where `data` is bytes or a readable binary stream, and `exists(path) -> bool`, plus a context for committing the manifest last. `WriteResult` SHALL report the stored path, sha256 and byte count computed while writing. All collectors SHALL write only through the sink.

#### Scenario: Write reports integrity data
- **WHEN** 1,024 bytes are written through any sink
- **THEN** the result reports 1,024 bytes and the sha256 of those bytes

#### Scenario: Streamed input
- **WHEN** `data` is a binary stream rather than bytes
- **THEN** the sink reads it in chunks without loading it all into memory and reports the same sha256 as for the equivalent bytes

### Requirement: LocalSink never overwrites
`LocalSink` SHALL write under `OUTPUT_DIR`, creating directories as needed. It SHALL open every file in exclusive-create mode and fail on collision without changing the existing file. It SHALL reject paths that are absolute or that resolve outside `OUTPUT_DIR`.

#### Scenario: Collision fails
- **WHEN** a file already exists at the target path
- **THEN** the write fails with a collision error and the existing file's bytes are unchanged

#### Scenario: Path traversal rejected
- **WHEN** a write is requested for `../outside.csv` or an absolute path
- **THEN** the write fails and nothing is created outside `OUTPUT_DIR`

#### Scenario: Two runs never overwrite
- **WHEN** `export` runs twice into the same `OUTPUT_DIR`
- **THEN** each run writes under its own run id directory and no file from the first run changes

### Requirement: Manifest written last
The sink's manifest context SHALL write the manifest only after every other file of the run has been written or has failed, and SHALL refuse further writes for the run after the manifest is committed.

#### Scenario: Manifest is the last file
- **WHEN** a run completes
- **THEN** the manifest's modification time is not earlier than any other file of that run

#### Scenario: No writes after commit
- **WHEN** a write is attempted after the manifest is committed
- **THEN** the write fails

### Requirement: AzureBlobSink stub
`AzureBlobSink` SHALL implement `OutputSink` backed by `src/integrations/azure/` (`AzureBlobClient`), validating that `AZURE_STORAGE_ACCOUNT_URL` is an `https://` URL and `AZURE_CONTAINER` is non-empty. When `OUTPUT_SINK=azure` is selected, `export` SHALL construct `AzureBlobSink`, wrap it in `RunWriter`, upload all collector artifacts without overwriting existing blobs, and upload `manifest.json` last.

#### Scenario: Azure selected with valid settings
- **WHEN** `OUTPUT_SINK=azure` with a valid `https://` account URL and non-empty container
- **THEN** `export` writes all collector outputs and `manifest.json` (last) to Azure Blob Storage through `AzureBlobSink`

#### Scenario: Azure selected with invalid settings
- **WHEN** `OUTPUT_SINK=azure` and `AZURE_STORAGE_ACCOUNT_URL` is `http://example`
- **THEN** `export` exits 1 with a message naming `AZURE_STORAGE_ACCOUNT_URL` before any Snyk or Azure request is made

### Requirement: Output path scheme
Output paths SHALL be defined in one module, using these defaults:
- `{product}/group/YYYY/MM/DD/{run_id}/issues.csv`
- `{product}/{org_slug}/YYYY/MM/DD/{run_id}/issues.csv` (only with `--split-by-org`)
- `audit-logs/{scope}/YYYY/MM/DD/{run_id}/audit_log.json` and `audit_log.csv`
- `inventory/YYYY/MM/DD/{run_id}/orgs.csv`, `projects.csv`, `targets.csv`
- `manifests/YYYY/MM/DD/{run_id}/manifest.json`

`product` SHALL be `code` for Snyk Code and `open-source` for Snyk Open Source. `YYYY/MM/DD` SHALL be the capture date in UTC. `scope` SHALL be `group` or `org-{org_id}`. `run_id` SHALL be time-sortable (a UTC timestamp plus a short random suffix) and appear in every path and log line. Multi-part exports SHALL use `issues.part-NNN.csv`.

#### Scenario: Product path
- **WHEN** a Snyk Code export is written for run `20261106T140000Z-a1b2c3` captured on 2026-11-06 UTC
- **THEN** the path is `code/group/2026/11/06/20261106T140000Z-a1b2c3/issues.csv`

#### Scenario: Capture date uses UTC
- **WHEN** the run starts at 2026-11-06T23:30:00-05:00
- **THEN** the date segment is `2026/11/07`

#### Scenario: Run ids sort by time
- **WHEN** two run ids are generated one second apart
- **THEN** the later id sorts after the earlier one as a string

