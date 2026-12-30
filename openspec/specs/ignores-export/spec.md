# ignores-export Specification

## Purpose
Collector for Snyk Open Source and Snyk Code ignored findings: read-only collection, raw evidence and normalised CSV outputs, approval correlation with explicit provenance, Export CSV cross-check, per-Org failure isolation, and deadline checkpointing.

## Requirements

### Requirement: Collect ignores for Snyk Open Source and Snyk Code
The `ignores` collector SHALL be read-only (issuing only `GET` requests) and SHALL collect ignored findings for both configured products:
- **Snyk Open Source:** call `GET /v1/org/{org_id}/project/{project_id}/ignores` for each in-scope project passing `SNYK_ORG_IDS` and `SNYK_PROJECT_ORIGINS`.
- **Snyk Code:** call the REST Policies endpoint for each in-scope Org (Consistent Ignores), reading ignore policies and review state.
When `IGNORES_ENABLED` is `false`, the collector SHALL skip execution cleanly. Both sources SHALL be recorded in the run manifest.

#### Scenario: Both products collected read-only
- **WHEN** `export --collectors ignores` runs with `Snyk Code` and `Snyk Open Source` configured
- **THEN** only `GET` requests are made, Open Source ignores are fetched per filtered project via V1, Code ignore policies are fetched per Org via REST, and both products appear in the manifest

#### Scenario: Consistent Ignores disabled on an Org
- **WHEN** the Code Policies endpoint reports that Consistent Ignores is disabled for one Org
- **THEN** the collector records that Org as Consistent-Ignores-disabled in the manifest, continues processing other Orgs, and does not fail the collector

#### Scenario: Zero-ignore projects still counted
- **WHEN** an in-scope project returns an empty ignores map
- **THEN** the project is still counted in the manifest's scanned-project coverage

### Requirement: Raw evidence and normalised CSV outputs per product
For each product, the collector SHALL write `{product}/group/YYYY/MM/DD/{run_id}/ignores.raw.json` containing the unmodified API responses as the evidence of record (`derived: false`), and `{product}/group/YYYY/MM/DD/{run_id}/ignores.csv` marked `derived: true` with `source_path` and `source_sha256` referencing `ignores.raw.json`. The CSV SHALL have these columns in order: `product, org_id, org_slug, project_id, target_id, issue_id, issue_type, ignore_path, reason_type, reason, created_at, expires_at, ignored_by, ignored_by_email, disregard_if_fixable, approval_status, approved_by, approved_at, approval_source`. When `IGNORES_INCLUDE_EXPIRED` is `false`, ignores whose `expires_at` is before the run start time (UTC) SHALL be omitted from `ignores.csv` while remaining in `ignores.raw.json`.

#### Scenario: Normalised CSV links back to raw JSON
- **WHEN** ignores are collected for Snyk Open Source
- **THEN** `open-source/group/YYYY/MM/DD/{run_id}/ignores.raw.json` is written with `derived: false`, and `ignores.csv` is written with the 19 columns in order, `derived: true`, `source_path` pointing to `ignores.raw.json`, and `source_sha256` matching its sha256

#### Scenario: Empty ignore results still produce evidence
- **WHEN** no ignores exist for a product across all in-scope Orgs
- **THEN** `ignores.raw.json` and a header-only `ignores.csv` (0 data rows) are written and listed in the manifest

#### Scenario: Expired ignores excluded when configured
- **WHEN** `IGNORES_INCLUDE_EXPIRED=false` and a project has one active ignore and one expired ignore
- **THEN** `ignores.csv` contains only the active ignore while `ignores.raw.json` retains the unmodified API response

### Requirement: Approval record with explicit provenance
The collector SHALL populate `approval_status` from the source when present (such as Code policy review state). It SHALL populate `approved_by` and `approved_at` from the source when present. When `approved_by` is not present in the source and `IGNORES_APPROVAL_FROM_AUDIT_LOGS` is `true`, the collector SHALL correlate against audit-log events by `org_id`, `project_id`, and timestamp, setting `approval_source` to `audit-log:<event_ref>` on an unambiguous match. When neither source provides a reviewer, `approved_by` and `approved_at` SHALL remain empty and `approval_source` SHALL be `unavailable`. The collector SHALL NEVER fabricate or guess an approver.

#### Scenario: Reviewer present in source
- **WHEN** a Code ignore policy includes review status, reviewer, and approval timestamp
- **THEN** `approval_status`, `approved_by`, and `approved_at` are populated from the policy and `approval_source` names the policy source

#### Scenario: Reviewer correlated from audit logs
- **WHEN** an ignore has no reviewer in its source payload and an unambiguous matching approval event exists in audit logs
- **THEN** `approved_by` and `approved_at` come from that audit-log event and `approval_source` is set to `audit-log` with the event reference

#### Scenario: Reviewer unavailable in all sources
- **WHEN** neither the ignore source nor audit logs provide an unambiguous reviewer
- **THEN** `approved_by` and `approved_at` are empty strings and `approval_source` is `unavailable`

### Requirement: Cross-check against Export CSV
When the `issues` collector has stored Export CSV files in the same run, the `ignores` collector SHALL count `Ignored` rows per product in those CSVs and compare that count with the number of normalised ignore rows. A non-zero difference SHALL be recorded in the manifest as a warning with the counts and difference, and SHALL NOT mark the collector failed.

#### Scenario: Count mismatch records a warning without failing
- **WHEN** the Export CSV for Snyk Open Source has 12 `Ignored` rows and `ignores.csv` has 10 rows
- **THEN** the manifest records a warning with both counts and the difference, and the collector status remains `succeeded`

### Requirement: Concurrency, per-Org isolation, and deadline checkpointing
The collector SHALL reuse `INVENTORY_CONCURRENCY` to bound concurrent API requests, isolate errors per Org so a failure in one Org does not stop other Orgs, and enforce `COLLECTOR_TIMEOUT_SECONDS`. Progress SHALL be checkpointed so that if the deadline expires, the collector stops cleanly, records any files already written, and marks itself `failed` (`incomplete` manifest, exit code 2).

#### Scenario: One Org fails while others succeed
- **WHEN** fetching ignores fails with 500 for one Org and succeeds for two other Orgs
- **THEN** ignores from the two healthy Orgs are written, the failing Org is named in the collector error, and the collector is marked `failed` (exit code 2)

#### Scenario: Collector deadline stops cleanly
- **WHEN** `COLLECTOR_TIMEOUT_SECONDS` expires mid-walk
- **THEN** the collector stops without issuing further requests, checkpoints progress, marks itself `failed` with a timeout summary, and the run finishes with an `incomplete` manifest (exit code 2)
