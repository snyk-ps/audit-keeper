# exporter-config Specification

## Purpose
Configuration sources and precedence, required and optional variables, validation that fails fast without echoing values, and secret redaction in logs.

## Requirements

### Requirement: Configuration sources and precedence
The system SHALL resolve each setting from these sources, highest precedence first: CLI flags, process environment variables, a `.env` file in the repository root, an optional YAML file at `config/audit_keeper.yaml` (or the path in `--config`), and built-in defaults. The YAML file SHALL hold non-secret settings only.

#### Scenario: Process environment overrides .env
- **WHEN** `.env` sets `OUTPUT_DIR=./from-dotenv` and the process environment sets `OUTPUT_DIR=./from-env`
- **THEN** the resolved `OUTPUT_DIR` is `./from-env`

#### Scenario: CLI flag overrides environment
- **WHEN** the environment sets `OUTPUT_DIR=./from-env` and the command is run with `--out ./from-cli`
- **THEN** the resolved output directory is `./from-cli`

#### Scenario: .env overrides YAML and YAML overrides defaults
- **WHEN** YAML sets `log_level: DEBUG` and `.env` does not set `LOG_LEVEL`
- **THEN** the resolved log level is `DEBUG`
- **WHEN** `.env` also sets `LOG_LEVEL=WARNING`
- **THEN** the resolved log level is `WARNING`

#### Scenario: Missing YAML file is not an error
- **WHEN** no YAML file exists at the default path and `--config` is not given
- **THEN** configuration loads from the other sources without error

#### Scenario: Secret in YAML is rejected
- **WHEN** the YAML file contains a `snyk_token` key
- **THEN** loading fails with exit code 1 and a message that secrets must come from the environment, and the value is not printed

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

### Requirement: Fail fast on missing or invalid required settings
The system SHALL validate configuration before any network call or file write. A missing or invalid setting SHALL produce exit code 1 and a message that names the variable. The message SHALL NOT include the value of any secret.

#### Scenario: Missing token
- **WHEN** `SNYK_TOKEN` is not set in any source
- **THEN** the command exits 1 with a message naming `SNYK_TOKEN` as missing

#### Scenario: Missing Group
- **WHEN** `SNYK_GROUP_ID` is not set
- **THEN** the command exits 1 with a message naming `SNYK_GROUP_ID` as missing

#### Scenario: Azure settings validated only for the Azure sink
- **WHEN** `OUTPUT_SINK=local` and `AZURE_CONTAINER` is unset
- **THEN** validation passes
- **WHEN** `OUTPUT_SINK=azure` and `AZURE_CONTAINER` is unset
- **THEN** the command exits 1 with a message naming `AZURE_CONTAINER`

### Requirement: Secrets never appear in output
The system SHALL hold `SNYK_TOKEN` as a secret value. It SHALL redact the token, any `Authorization` header and the value of any variable marked secret from all log records, error messages, exception text, dry-run output, `check-config` output and the run manifest.

#### Scenario: Token absent from logs during a run
- **WHEN** an export runs at DEBUG log level with a known test token and every HTTP call is logged
- **THEN** the captured log output does not contain the token string

#### Scenario: Token absent from error output
- **WHEN** an HTTP call fails and the exception includes request details
- **THEN** the printed error does not contain the token string or the `Authorization` header value

#### Scenario: Settings representation is redacted
- **WHEN** the settings object is converted to a string or dumped for display
- **THEN** the token is shown as a redaction marker, not its value

### Requirement: Committed example configuration
The repository SHALL include `.env.example` listing every supported variable with placeholder values and a comment for each. It SHALL contain no real token, Group ID or Org ID. `.env` SHALL remain gitignored.

#### Scenario: Example file contains placeholders only
- **WHEN** `.env.example` is inspected
- **THEN** `SNYK_TOKEN` has a placeholder value and every variable in the supported list is present
