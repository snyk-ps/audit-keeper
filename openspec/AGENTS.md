| Capability | Path | Description |
| --- | --- | --- |
| audit-log-export | `openspec/specs/audit-log-export/spec.md` | Group and optional per-Org audit-log collection, JSON/CSV output, and watermark state. |
| azure-blob-client | `openspec/specs/azure-blob-client/spec.md` | Azure Blob Storage client and sink using DefaultAzureCredential, with no-overwrite uploads, sha256 and byte-count metadata, and quiet Azure SDK logging. |
| exporter-cli | `openspec/specs/exporter-cli/spec.md` | CLI subcommands (`export`, `verify-manifest`, `check-config`), flags, and exit codes. |
| exporter-config | `openspec/specs/exporter-config/spec.md` | Configuration sources, precedence, supported variables, validation, and secret redaction. |
| fake-snyk-api | `openspec/specs/fake-snyk-api/spec.md` | Localhost fake Snyk API server used for offline smoke tests and integration tests. |
| ignores-export | `openspec/specs/ignores-export/spec.md` | Snyk Open Source and Snyk Code ignored findings collection, raw/normalised outputs, approval correlation, and Export cross-check. |
| inventory-export | `openspec/specs/inventory-export/spec.md` | Snapshot export of Snyk Orgs, projects, and targets to CSV. |
| issues-export | `openspec/specs/issues-export/spec.md` | Snyk Code and Snyk Open Source issue exports via the Group Export API, polling, and optional org splitting. |
| output-sink | `openspec/specs/output-sink/spec.md` | OutputSink protocol, no-overwrite LocalSink, AzureBlobSink contract, RunWriter manifest-last ordering, and path scheme. |
| run-manifest | `openspec/specs/run-manifest/spec.md` | Run manifest schema, sha256/size/row-count recording, and manifest verification. |
| snyk-api-client | `openspec/specs/snyk-api-client/spec.md` | Shared Snyk HTTP client with retries, timeouts, pagination, and redacted JSON logging. |
