# issues-export Specification

## Purpose
Export API collector for Snyk Code and Snyk Open Source issues: start, poll, fetch result, download unmodified, completeness check, POST budget guard, and optional derived split by Org.

## Requirements

### Requirement: Start one Group export per product
The issues collector SHALL start one export per configured product with `POST /rest/groups/{group_id}/export`. The JSON:API body SHALL set `data.attributes.dataset` to `issues` and `data.attributes.formats` to `["csv"]`, and SHALL build `data.attributes.filters` from configuration: `product_name` (that one product), `introduced.from` (always set, from `SNYK_INTRODUCED_FROM`), and `project_origin`, `issue_status` and `orgs` only when configured. The JSON:API `type` value and attribute names SHALL follow the published spec, confirmed during implementation.

#### Scenario: Two products, two POSTs
- **WHEN** the products are `Snyk Code` and `Snyk Open Source`
- **THEN** exactly two export POSTs are made, one with `product_name: ["Snyk Code"]` and one with `product_name: ["Snyk Open Source"]`

#### Scenario: Optional filters omitted when empty
- **WHEN** `SNYK_PROJECT_ORIGINS`, `SNYK_ISSUE_STATUSES` and `SNYK_ORG_IDS` are empty
- **THEN** the request filters contain only `product_name` and `introduced`

#### Scenario: Optional filters included when set
- **WHEN** `SNYK_PROJECT_ORIGINS=github,azure-repos` and `SNYK_ORG_IDS=o1,o2`
- **THEN** the filters include `project_origin: ["github","azure-repos"]` and `orgs: ["o1","o2"]`

### Requirement: Poll until finished, retry once on error
The collector SHALL poll `GET /rest/groups/{group_id}/jobs/export/{export_id}` every 5 to 30 seconds until the job finishes. A response with HTTP status `303` SHALL be treated as finished without parsing the response body, without following the redirect, without sending the API token to any redirect `Location`, and without consuming the one retry; the collector SHALL proceed directly to `GET /rest/groups/{group_id}/export/{export_id}`. A response with HTTP status `200` SHALL parse `data.attributes.status`: `PENDING` and `STARTED` SHALL continue polling, `FINISHED` SHALL proceed to fetch the result, and both `ERRORED` and `ERROR` SHALL be treated as failure. If a `200` response body is not valid JSON or does not contain the expected status field, the collector SHALL mark that product's export failed with a message naming the structural error and MUST NOT include the response body or API token. On job failure (`ERRORED` or `ERROR`), the collector SHALL start the export again once. On a second failure, or when the overall poll timeout expires, it SHALL mark that product's export failed.

#### Scenario: Finishes with HTTP 303 and empty body
- **WHEN** the job poll returns `200` with status `PENDING` and the next poll returns `303` with an empty body
- **THEN** the collector treats the job as finished without parsing the body or following the redirect, does not consume its retry, and proceeds to `GET /rest/groups/{group_id}/export/{export_id}`

#### Scenario: Finishes after pending with HTTP 200 JSON
- **WHEN** the job reports `PENDING`, then `STARTED`, then `FINISHED` with HTTP `200` JSON bodies
- **THEN** the collector proceeds to fetch the result

#### Scenario: Malformed HTTP 200 poll body fails cleanly
- **WHEN** the job poll returns HTTP `200` with an empty or non-JSON body or without `data.attributes.status`
- **THEN** that product's export is marked failed with a message naming the structural error and containing neither the response body nor the API token

#### Scenario: ERRORED then success on retry
- **WHEN** the first job reports `ERRORED` and the restarted job finishes (via `303` or `200` `FINISHED`)
- **THEN** the product export succeeds, two POSTs are recorded, and the manifest notes one retry

#### Scenario: Fails twice
- **WHEN** both jobs report `ERROR`
- **THEN** the product export is marked failed with the status in the error summary, and the collector is marked `failed`

#### Scenario: Poll timeout
- **WHEN** the job never finishes within the configured poll timeout
- **THEN** the product export is marked failed with a timeout summary

### Requirement: Fetch result and download unmodified
After `FINISHED`, the collector SHALL fetch `GET /rest/groups/{group_id}/export/{export_id}` and read `status`, `row_count` and `results[]`. It SHALL support one or several file URLs in `results[]`. It SHALL download each file immediately, streaming it to the sink while computing sha256 and byte count. The stored bytes SHALL be identical to the downloaded bytes. When there are several files, each SHALL be stored as a numbered part and all parts recorded in the manifest.

#### Scenario: Single file stored byte for byte
- **WHEN** `results[]` has one file URL
- **THEN** one `issues.csv` is written, and its sha256 equals the sha256 of the bytes the server sent

#### Scenario: Multi-file result
- **WHEN** `results[]` has three file URLs
- **THEN** three part files are written, each with its own sha256, bytes and row count, and the manifest groups them under the same export

#### Scenario: Unrecognised result entry
- **WHEN** a `results[]` entry has no recognisable URL field
- **THEN** the product export is marked failed with a message describing the entry's keys, not its values

### Requirement: Completeness check against row_count
The collector SHALL count the data rows of each stored CSV with the standard `csv` module, so that quoted multi-line fields count as one row. It SHALL compare the total with the API `row_count`, record both numbers and a match flag in the manifest, and mark the collector `failed` on a mismatch. The stored file SHALL be kept either way.

#### Scenario: Multi-line field counted once
- **WHEN** the CSV has 300 data rows and one field contains embedded newlines inside quotes, and `row_count` is 300
- **THEN** the counted rows are 300 and the match flag is true

#### Scenario: Mismatch fails the collector
- **WHEN** the CSV has 299 data rows and `row_count` is 300
- **THEN** the file is kept, the manifest records 299 and 300 with match false, and the collector is marked `failed`

### Requirement: Export POST budget guard
The collector SHALL persist the timestamp of every export POST in `STATE_DIR`. Before each POST it SHALL count POSTs in the previous rolling 60 minutes. If one more would exceed 20, it SHALL NOT POST, and SHALL mark that product's export failed with a message giving the count and the earliest time a POST is allowed again. Dry runs SHALL NOT read or write this state.

#### Scenario: Under budget
- **WHEN** 18 POSTs were made in the last hour
- **THEN** a POST is allowed and the state records 19

#### Scenario: Budget reached
- **WHEN** 20 POSTs were made in the last hour
- **THEN** no POST is made and the error says when the next POST is allowed

#### Scenario: Old POSTs expire
- **WHEN** 20 POSTs were recorded, all more than 60 minutes ago
- **THEN** a POST is allowed

### Requirement: Optional derived split by Org
With `--split-by-org`, after the original export file is stored, the collector SHALL write one derived CSV per Org by routing each row on `ORG_PUBLIC_ID`. Each derived file SHALL have the same header and column order and the same quoting, with rows unmodified and multi-line fields preserved. The folder name SHALL be `ORG_SLUG` sanitised for paths. The manifest SHALL include a map of slug to Org ID and display name, label each derived file `derived: true`, and record whether the sum of split rows equals the original row count. The original file SHALL remain the evidence of record.

#### Scenario: Row conservation
- **WHEN** a 300-row export spanning 4 Orgs is split
- **THEN** 4 derived files are written, their data rows sum to 300, and the manifest records the conservation check as passed

#### Scenario: Multi-line field preserved
- **WHEN** a row with a quoted multi-line field is routed
- **THEN** re-reading that row from the derived file with the `csv` module gives field values identical to the original row

#### Scenario: Unsafe slug sanitised
- **WHEN** `ORG_SLUG` contains `../` or characters outside letters, digits, `-` and `_`
- **THEN** the folder name contains only safe characters and stays under the product directory

#### Scenario: Split runs only after the original is stored
- **WHEN** writing the original file fails
- **THEN** no derived files are written for that product
