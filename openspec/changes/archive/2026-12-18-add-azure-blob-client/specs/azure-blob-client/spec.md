# azure-blob-client Specification

## Purpose
Azure Blob Storage client and `AzureBlobSink` under `src/integrations/azure/` for immutable, no-overwrite evidence delivery using `DefaultAzureCredential`.

## ADDED Requirements

### Requirement: Azure Blob client authentication via DefaultAzureCredential
`AzureBlobClient` under `src/integrations/azure/client.py` SHALL authenticate to `AZURE_STORAGE_ACCOUNT_URL` using `azure.identity.DefaultAzureCredential`. It SHALL NOT require Azure Key Vault, storage account keys, or SAS tokens.

#### Scenario: Client initializes with DefaultAzureCredential
- **WHEN** `AzureBlobClient` is constructed with an `https://` account URL and a non-empty container name
- **THEN** it creates a `BlobServiceClient` for that account URL using `DefaultAzureCredential` and targets the configured container

#### Scenario: Invalid account URL or empty container rejected
- **WHEN** `account_url` does not start with `https://` or `container` is empty
- **THEN** construction raises `ValueError` naming `AZURE_STORAGE_ACCOUNT_URL` or `AZURE_CONTAINER`

### Requirement: No-overwrite blob upload with integrity and metadata
`AzureBlobSink` under `src/integrations/azure/sink.py` SHALL implement `OutputSink`. It SHALL upload each blob with overwrite disabled (`overwrite=False` / `If-None-Match: *`), compute `sha256` and `byte_count` while streaming `bytes` or `BinaryIO` input without loading large streams into memory, and attach non-secret blob metadata including `sha256` and any caller-supplied metadata (such as `run_id`).

#### Scenario: Successful bytes upload
- **WHEN** `write("code/group/2026/11/06/run1/issues.csv", b"hello", {"run_id": "run1"})` is called and the blob does not exist
- **THEN** the blob is uploaded with `overwrite=False`, metadata includes `run_id` and `sha256`, and `WriteResult` returns the path, sha256, and byte count `5`

#### Scenario: Streamed upload computes sha256 incrementally
- **WHEN** `data` is a `BinaryIO` stream
- **THEN** the sink streams it in chunks, uploads without buffering the entire stream in memory, sets `sha256` in blob metadata, and returns the matching `WriteResult`

#### Scenario: Collision fails without overwriting
- **WHEN** a blob already exists at the target path and Azure returns a conflict/precondition error (`ResourceExistsError`)
- **THEN** `write` raises `FileExistsError` and does not overwrite the existing blob

#### Scenario: Path traversal and absolute paths rejected
- **WHEN** `write` or `exists` is called with an absolute path or a path containing `..` segments
- **THEN** the call raises `ValueError` before making any Azure request

### Requirement: Blob existence check
`AzureBlobSink.exists(path)` SHALL return `True` when the blob exists in the configured container and `False` otherwise.

#### Scenario: Existing and missing blobs
- **WHEN** `exists(path)` is called for an uploaded blob
- **THEN** it returns `True`
- **WHEN** `exists(path)` is called for a non-existent blob
- **THEN** it returns `False`

### Requirement: Quiet Azure SDK logging by default
The logging configuration SHALL set `azure` SDK loggers to `WARNING` by default so Azure HTTP policy logs do not flood stdout during scheduled Container App Job runs.

#### Scenario: Azure SDK INFO logs suppressed
- **WHEN** `configure_logging("INFO")` is called
- **THEN** the `azure` logger level is `WARNING`
