# Proposal: Add Azure Blob Client & Container App Job Readiness

## Why

Audit Keeper currently writes Snyk evidence only to a local directory (`LocalSink`), while `AzureBlobSink` is a stub that validates `AZURE_STORAGE_ACCOUNT_URL` and `AZURE_CONTAINER` and raises `NotImplementedError`. To run Audit Keeper in production as a scheduled **Azure Container App Job** for the customer's SOC 2 Type II retention, we need:

1. A real Azure Blob Storage client and `OutputSink` implementation under `src/integrations/azure/` that uploads immutable evidence files using Managed Identity (`DefaultAzureCredential`) without requiring Azure Key Vault.
2. A production-ready `Dockerfile` configured for scheduled Azure Container App Job execution.
3. A cleaned-up `README.md` with the Snyk PS scoping disclaimer, an Azure Container Apps deployment runbook, and local development instructions moved toward the end.

## What Changes

- **New capability (`azure-blob-client`)**: Introduce `src/integrations/azure/` (`client.py`, `sink.py`, `__init__.py`) implementing `AzureBlobClient` and `AzureBlobSink` on top of `azure-storage-blob` and `azure-identity` (`DefaultAzureCredential`).
- **Update `output-sink`**: Replace the `AzureBlobSink` stub behavior with real, no-overwrite (`If-None-Match: *`) streaming uploads, blob metadata (`run_id`, `sha256`), `exists()`, and `RunWriter` manifest-last delivery in `src/commands/export.py`.
- **Container App Job `Dockerfile`**: Configure `ENTRYPOINT ["python", "src/main.py"]` and `CMD ["export"]` on the existing multi-stage non-root image so Container App Jobs run `export` by default while still supporting CLI subcommand overrides.
- **Documentation (`README.md`)**:
  - Add the Snyk PS disclaimer banner at the top.
  - Remove template/meta boilerplate (`TEMPLATE_VERSION 1.2.0`, OpenSpec workflow note) and non-feature bullets from **Features**.
  - Add an Azure Container Apps scheduled job deployment runbook (secrets via Container App Job env vars, Managed Identity with `Storage Blob Data Contributor`, optional Azure Files mount for config/state).
  - Move local development installation and testing sections toward the end of `README.md`.
- **OpenSpec capability index (`openspec/AGENTS.md`)**: Add `openspec/AGENTS.md` with a single markdown table (`Capability | Path | Description`) indexing every canonical capability currently in `openspec/specs/<capability>/spec.md` (excluding active change deltas until archived, per `.cursor/rules/openspec.mdc`).

## Capabilities

### New Capabilities
- `azure-blob-client`: Azure Blob Storage client and `AzureBlobSink` under `src/integrations/azure/` using `DefaultAzureCredential`, no-overwrite uploads, streaming sha256/byte-count computation, and blob metadata.

### Modified Capabilities
- `output-sink`: Replace the `AzureBlobSink` stub requirement with live Azure Blob delivery integrated into `export` and `RunWriter`.

## Non-Goals

- **No Azure Key Vault integration**: `SNYK_TOKEN` is supplied via Container App Job secrets mapped to environment variables; Azure Blob access uses Managed Identity (`DefaultAzureCredential`).
- **No Bicep/Terraform or IaC**: Portal/CLI deployment instructions in `README.md` are sufficient.
- **No live Azure calls in default tests**: Unit tests under `tests/integrations/azure/` mock the Azure SDK so `uv run pytest` stays offline.
- **No changes to `LocalSink` or the output path scheme**: Existing local exports and path layout remain unchanged.
