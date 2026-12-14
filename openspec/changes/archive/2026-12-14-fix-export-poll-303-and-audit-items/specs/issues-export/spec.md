## MODIFIED Requirements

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
