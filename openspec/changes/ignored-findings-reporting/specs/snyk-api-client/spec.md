## MODIFIED Requirements

### Requirement: Authentication and media type headers
Every request SHALL send `Authorization: token <SNYK_TOKEN>`. REST requests SHALL send `Accept: application/vnd.api+json`, and REST requests with a body SHALL send `Content-Type: application/vnd.api+json`. V1 requests (such as `GET /v1/org/{org_id}/project/{project_id}/ignores`) SHALL send `Accept: application/json` and SHALL NOT send a REST `version` query parameter. Export file downloads from signed URLs SHALL NOT send the `Authorization` header.

#### Scenario: REST headers present
- **WHEN** a REST GET is made
- **THEN** the request has the `Authorization` and `Accept: application/vnd.api+json` headers

#### Scenario: V1 headers present
- **WHEN** a V1 GET is made to `/org/{org_id}/project/{project_id}/ignores`
- **THEN** the request targets `{SNYK_API_BASE}/v1/org/{org_id}/project/{project_id}/ignores` with `Authorization` and `Accept: application/json`, no `version` query parameter, and uses the shared retry and structured logging behavior

#### Scenario: Token not sent to file storage
- **WHEN** an export result file is downloaded from a signed storage URL
- **THEN** the download request has no `Authorization` header

### Requirement: Pinned API versions
Every REST request SHALL carry an explicit `version` query parameter. Versions SHALL be defined as constants in one module: Export `2024-10-15`, Audit Logs `2024-04-29`, Orgs, projects, targets and self pinned to their latest GA version in the published spec, and Policies (`SNYK_API_VERSION_POLICIES`) pinned to its verified GA version. Each version SHALL be overridable from configuration. The versions used SHALL be recorded in the run manifest.

#### Scenario: Version on every REST call
- **WHEN** any REST call is made (including Policies)
- **THEN** its query string includes `version=` with that endpoint's configured version

#### Scenario: Override a version
- **WHEN** the configuration overrides the policies or audit-logs version
- **THEN** those calls use the override and the manifest records the override
