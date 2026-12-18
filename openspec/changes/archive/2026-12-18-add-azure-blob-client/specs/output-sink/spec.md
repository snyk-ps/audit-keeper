# output-sink Delta Specification

## MODIFIED Requirements

### Requirement: AzureBlobSink stub
`AzureBlobSink` SHALL implement `OutputSink` backed by `src/integrations/azure/` (`AzureBlobClient`), validating that `AZURE_STORAGE_ACCOUNT_URL` is an `https://` URL and `AZURE_CONTAINER` is non-empty. When `OUTPUT_SINK=azure` is selected, `export` SHALL construct `AzureBlobSink`, wrap it in `RunWriter`, upload all collector artifacts without overwriting existing blobs, and upload `manifest.json` last.

#### Scenario: Azure selected with valid settings
- **WHEN** `OUTPUT_SINK=azure` with a valid `https://` account URL and non-empty container
- **THEN** `export` writes all collector outputs and `manifest.json` (last) to Azure Blob Storage through `AzureBlobSink`

#### Scenario: Azure selected with invalid settings
- **WHEN** `OUTPUT_SINK=azure` and `AZURE_STORAGE_ACCOUNT_URL` is `http://example`
- **THEN** `export` exits 1 with a message naming `AZURE_STORAGE_ACCOUNT_URL` before any Snyk or Azure request is made
