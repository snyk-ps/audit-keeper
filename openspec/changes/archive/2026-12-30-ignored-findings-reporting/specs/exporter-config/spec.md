## MODIFIED Requirements

### Requirement: Supported variables and defaults
The system SHALL support these variables with these defaults: `SNYK_TOKEN` (secret, required), `SNYK_API_BASE` (`https://api.us.snyk.io`), `SNYK_GROUP_ID` (required), `SNYK_ORG_IDS` (empty means all Orgs in the Group), `SNYK_PRODUCTS` (`Snyk Code,Snyk Open Source`), `SNYK_PROJECT_ORIGINS` (empty means no origin filter), `SNYK_ISSUE_STATUSES` (empty means all), `SNYK_INTRODUCED_FROM` (`2015-01-01`), `IGNORES_ENABLED` (`true`), `IGNORES_INCLUDE_EXPIRED` (`true`), `IGNORES_APPROVAL_FROM_AUDIT_LOGS` (`true`), `SNYK_API_VERSION_POLICIES` (pinned GA policies version), `OUTPUT_SINK` (`local`), `OUTPUT_DIR` (`./out`), `STATE_DIR` (`./state`), `AZURE_STORAGE_ACCOUNT_URL` and `AZURE_CONTAINER` (no default), and `LOG_LEVEL` (`INFO`). It SHALL also support the tuning variables listed in the design (timeouts, poll interval, audit-log lookback, per-Org audit logs, inventory concurrency, API version overrides), each with a documented default. Comma-separated values SHALL be split and stripped of surrounding whitespace, and empty items SHALL be dropped.

#### Scenario: Defaults apply when only required variables are set
- **WHEN** only `SNYK_TOKEN` and `SNYK_GROUP_ID` are set
- **THEN** the REST base is `https://api.us.snyk.io/rest`, the V1 base is `https://api.us.snyk.io/v1`, the products are `Snyk Code` and `Snyk Open Source`, `IGNORES_ENABLED`, `IGNORES_INCLUDE_EXPIRED`, and `IGNORES_APPROVAL_FROM_AUDIT_LOGS` are all `true`, the sink is `local` and the output directory is `./out`

#### Scenario: Product values are case-sensitive and kept as given
- **WHEN** `SNYK_PRODUCTS` is ` Snyk Code , Snyk Open Source `
- **THEN** the resolved products are exactly `Snyk Code` and `Snyk Open Source`

#### Scenario: Invalid enumerated value
- **WHEN** `OUTPUT_SINK=s3` or `SNYK_ISSUE_STATUSES=Closed`
- **THEN** loading fails with exit code 1 and a message naming the variable and the allowed values
