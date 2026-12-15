## MODIFIED Requirements

### Requirement: Raw JSON and flattened CSV outputs
For each scope the collector SHALL write `audit_log.json`, a JSON array whose elements are the raw page response bodies exactly as returned (the evidence of record), and `audit_log.csv` with columns `created,event,group_id,org_id,project_id,actor,content_json`. When a page's `data` field is an object containing an `items` list (such as `{"type": "audit_log_search", "items": [...]}`), the collector SHALL read events from `data.items`. Each flat event item SHALL map `created`, `event`, `group_id`, `org_id`, and `project_id` onto the corresponding columns, using empty strings for omitted optional fields. `content_json` SHALL be the item's `content` object serialised as compact JSON (or empty string when absent). `actor` SHALL come from a top-level actor or user field (including `user_id`), or from an actor or user field inside `content`, and SHALL be empty when none is present. The CSV data row count SHALL equal the total number of items across all pages. The manifest SHALL record, per scope, whether any actor value was found. Watermark advancement rules SHALL remain unchanged.

#### Scenario: Raw pages preserved
- **WHEN** two pages are fetched
- **THEN** `audit_log.json` parses as an array of two elements, and each element's bytes equal that page's response body

#### Scenario: Events read from data.items object envelope
- **WHEN** two pages return `data` as `{"type": "audit_log_search", "items": [...]}` with 3 flat event items in total, some omitting `org_id`, `project_id`, or `user_id`
- **THEN** `audit_log.csv` has 3 data rows with missing optional fields as empty strings, `content_json` as compact JSON, `actor` populated from `user_id` where present, and `actor_found` is true

#### Scenario: Actor found inside content
- **WHEN** an item in `data.items` has no top-level actor or `user_id` but `content` has a user id
- **THEN** that row's `actor` holds the user id and the manifest records `actor_found` as true

#### Scenario: No actor anywhere
- **WHEN** no item in `data.items` has an actor or `user_id` field
- **THEN** the `actor` column is empty on every row and the manifest records `actor_found` as false

#### Scenario: Empty items list
- **WHEN** a page returns `{"type": "audit_log_search", "items": []}`
- **THEN** `audit_log.csv` has only the header row (0 data rows) and the watermark still advances
