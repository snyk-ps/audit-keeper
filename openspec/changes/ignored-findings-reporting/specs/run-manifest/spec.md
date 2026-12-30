## MODIFIED Requirements

### Requirement: Manifest content
Each run SHALL write one JSON manifest containing: `run_id`; `tool_version` read from `VERSION`; `started_at` and `finished_at` in UTC; `status` (`complete` or `incomplete`); for each selected collector, its `status` (`succeeded` or `failed`), an error summary when failed, and its time window; `config_hash`; the API versions used (including `policies` when applicable); and a `files` list. Each file entry SHALL have `path`, `sha256`, `bytes`, `rows`, `derived` and `collector`. Derived file entries produced from an evidence-of-record file (such as `ignores.csv`) SHALL also carry `source_path` and `source_sha256`. Export file entries SHALL also have the API `row_count` and a `row_count_match` flag. The manifest SHALL also hold: the Org slug map and split conservation result when `--split-by-org` is used; the audit-log actor-found flag per scope; and for the `ignores` collector, source coverage (products, scanned projects, Orgs with Consistent Ignores disabled), approval provenance counts per source, Export CSV cross-check counts, and any non-fatal warnings.

#### Scenario: Complete run manifest
- **WHEN** all collectors succeed
- **THEN** the manifest status is `complete`, every collector is `succeeded`, and every written file appears with its sha256, bytes and rows

#### Scenario: Ignores collector manifest metadata and lineage
- **WHEN** the `ignores` collector completes alongside `issues`
- **THEN** `ignores.csv` entries have `derived: true`, `source_path` pointing to `ignores.raw.json`, and `source_sha256` matching it, and the `ignores` collector entry records source coverage, approval provenance counts, Export cross-check counts, and any warnings

#### Scenario: Incomplete run manifest
- **WHEN** one collector fails
- **THEN** the manifest status is `incomplete` and that collector has status `failed` with an error summary

#### Scenario: Partial files of a failed collector are listed
- **WHEN** a collector writes some files and then fails
- **THEN** the files it wrote are listed in the manifest, so the stored bytes are accounted for
