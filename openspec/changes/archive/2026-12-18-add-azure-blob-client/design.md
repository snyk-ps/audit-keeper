# Design: Azure Blob Client & Container App Job Readiness

## Context

`Audit_Keeper` separates evidence collection from storage through the `OutputSink` protocol (`src/integrations/sink.py`) and `RunWriter`, which guarantees `manifest.json` is written last and prevents writes after commit. Today `src/integrations/azure_sink.py` is a stub that validates `AZURE_STORAGE_ACCOUNT_URL` and `AZURE_CONTAINER` and raises `NotImplementedError`.

In production, Audit Keeper runs as a scheduled **Azure Container App Job**. `SNYK_TOKEN` is injected as a Container App Job secret mapped to an environment variable (no Key Vault). Azure Blob Storage is accessed via the job's Managed Identity (`DefaultAzureCredential`) with the `Storage Blob Data Contributor` role.

## Goals / Non-Goals

**Goals:**
- Implement `src/integrations/azure/` (`client.py`, `sink.py`, `__init__.py`) for no-overwrite Azure Blob uploads with streaming `sha256` and `byte_count` computation.
- Wire `AzureBlobSink` into `src/commands/export.py` when `OUTPUT_SINK=azure`.
- Suppress noisy `azure.*` SDK INFO HTTP logs by default.
- Make `Dockerfile` ready for Azure Container App Job execution out of the box.
- Overhaul `README.md` to match the Snyk PS integration runbook structure (`data/tmp_context/sample/README.md`).

**Non-Goals:**
- Azure Key Vault SDK integration.
- SAS token or storage account connection string authentication.
- Bicep/Terraform templates.
- Live Azure integration tests in the default `pytest` suite.

## Decisions

### 1. Package Layout: `src/integrations/azure/`
Move Azure Blob logic out of the single stub file `src/integrations/azure_sink.py` into a dedicated package:
- `src/integrations/azure/__init__.py` — exports `AzureBlobClient`, `AzureBlobSink`, `BlobCollisionError`.
- `src/integrations/azure/client.py` — thin wrapper around `azure.storage.blob.BlobServiceClient` and `azure.identity.DefaultAzureCredential`. Encapsulates container client creation, `upload_blob(..., overwrite=False, metadata=...)`, `exists()`, and mapping `ResourceExistsError` (HTTP 409/412 `BlobAlreadyExists`) to a domain collision error (`FileExistsError` / `BlobCollisionError`).
- `src/integrations/azure/sink.py` — `AzureBlobSink` implementing `OutputSink`:
  - Validates `account_url` (must start with `https://`) and `container` (non-empty).
  - Rejects absolute paths or `..` path traversal segments before calling Azure.
  - Wraps `bytes` or `BinaryIO` in a hashing stream reader that computes `sha256` and `byte_count` incrementally in chunks while `azure-storage-blob` reads the stream, avoiding buffering large exports in memory.
  - Sets blob metadata after/during upload: includes caller metadata plus `sha256` (and `run_id` when provided). Note: because `sha256` is only known after streaming completes, `AzureBlobSink` sets metadata via `set_blob_metadata` after upload completes (or passes `metadata` directly for `bytes` input).
  - Implements `exists(path) -> bool`.
- Remove `src/integrations/azure_sink.py` (or re-export if any external import needs it; update `src/commands/export.py` and tests to import from `integrations.azure`).

### 2. Authentication & Secret Handling
- `AzureBlobClient` uses `DefaultAzureCredential()` from `azure-identity`.
  - On Azure Container Apps: uses the job's system-assigned (or user-assigned) Managed Identity.
  - Locally: uses `az login` or standard Entra ID environment variables.
- No Key Vault client is added. `SNYK_TOKEN` remains a process environment variable backed by Container App Job secrets.
- `azure.*` loggers are set to `WARNING` in `common/logging.py` by default so `HttpLoggingPolicy` does not flood stdout.

### 3. Dependencies
- Add `azure-storage-blob` and `azure-identity` to `dependencies` in `pyproject.toml` (and remove the empty `[project.optional-dependencies] azure = []` placeholder) so the default `uv sync` and Docker image include Azure Blob support.
- Run Snyk Open Source and Snyk Code checks before merging.

### 4. `Dockerfile` for Azure Container App Jobs
- Keep the existing multi-stage `uv` builder (`ghcr.io/astral-sh/uv:python3.12-bookworm-slim`) and non-root runtime (`python:3.12-slim-bookworm`, user `nonroot`, `PYTHONUNBUFFERED=1`).
- Change:
  ```dockerfile
  ENTRYPOINT ["python", "src/main.py"]
  CMD ["export"]
  ```
  This lets an Azure Container App Job run `export` with zero command/args overrides, while still allowing `docker run <image> check-config --offline` or `docker run <image> verify-manifest ...`.

### 5. `README.md` Restructure
Model `README.md` on `data/tmp_context/sample/README.md`:
1. Top banner: `# ⚠️⚠️⚠️ Disclaimer: Use of this integration requires a PS scoping ticket. ⚠️⚠️⚠️`
2. Title & concise **Description** (no `TEMPLATE_VERSION 1.2.0` or OpenSpec workflow boilerplate).
3. **Table of contents**
4. **Quick start** (Production / Container App Job first, Local dev second)
5. **Configuration** (link to `CONFIGURATION.md`, secrets summary table)
6. **Usage** (CLI commands: `export`, `verify-manifest`, `check-config`)
7. **Features** (only real user-facing product features — remove stub/pytest/Docker/GitHub Actions/VERSION bullets)
8. **Deployment** (Azure Container Apps scheduled job portal walkthrough: secrets as env vars without Key Vault, Managed Identity + `Storage Blob Data Contributor`, optional Azure Files mount for config/state, sizing, replica timeout, logs)
9. **Troubleshooting**
10. **Local development & testing** (moved toward the end: prerequisites, `uv sync`, fake API smoke test, `uv run pytest`)
11. **More documentation** (`CONFIGURATION.md`, `CONTRIBUTING.md`)

### 6. Capability Index (`openspec/AGENTS.md`)
Per `.cursor/rules/openspec.mdc`, create `openspec/AGENTS.md` containing a single markdown table with columns `Capability | Path | Description` — one row for each canonical capability in `openspec/specs/<capability>/spec.md` (`audit-log-export`, `exporter-cli`, `exporter-config`, `fake-snyk-api`, `inventory-export`, `issues-export`, `output-sink`, `run-manifest`, `snyk-api-client`). Active change deltas (including `azure-blob-client`) are omitted until `openspec archive add-azure-blob-client` promotes them into `openspec/specs/`.

## Risks / Trade-offs

- **Streaming `sha256` with blob metadata**: When `data` is a `BinaryIO` stream, `sha256` is only known at EOF. Calling `set_blob_metadata` right after `upload_blob` requires the Managed Identity to have `Storage Blob Data Contributor` (which includes both write and metadata permissions). Document this role explicitly in `README.md`.
- **State persistence in ACA**: Audit-log watermarks live in `STATE_DIR`. In a stateless Container App Job, each run falls back to `AUDIT_LOG_LOOKBACK_DAYS` (90 days) unless an Azure Files volume is mounted at `STATE_DIR`. Document this clearly in the Deployment section.
