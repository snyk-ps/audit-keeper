# Tasks: `add-azure-blob-client`

## 1. Dependencies
- [ ] Add `azure-storage-blob` and `azure-identity` to `dependencies` in `pyproject.toml`, remove the empty `[project.optional-dependencies] azure` placeholder, and run `uv sync` to update `uv.lock`.

## 2. Azure Blob Client & Sink (`src/integrations/azure/`)
- [ ] Create `src/integrations/azure/client.py` implementing `AzureBlobClient` with `DefaultAzureCredential`, `upload_blob(..., overwrite=False)`, `set_metadata(...)`, and `exists(...)`, mapping `ResourceExistsError` to `FileExistsError`.
- [ ] Create `src/integrations/azure/sink.py` implementing `AzureBlobSink` (`OutputSink`) with `https://` / container validation, path normalization/traversal rejection, streaming sha256 + byte-count wrapper, and blob metadata (`sha256`, `run_id`, caller metadata).
- [ ] Create `src/integrations/azure/__init__.py` exporting `AzureBlobClient` and `AzureBlobSink`, and remove the old stub `src/integrations/azure_sink.py`.
- [ ] Wire `AzureBlobSink` into `src/commands/export.py` when `settings.output_sink == "azure"` (passing it to `RunWriter`).
- [ ] Set the `azure` logger level to `WARNING` by default in `src/common/logging.py`.

## 3. Unit Tests
- [ ] Add unit tests in `tests/integrations/azure/test_client.py` and `tests/integrations/azure/test_sink.py` covering `DefaultAzureCredential` wiring, bytes and streaming uploads, sha256/byte_count accuracy, blob metadata, collision (`FileExistsError`), path traversal rejection, and `exists()`.
- [ ] Update existing tests in `tests/` that asserted `AzureBlobSink` raised `NotImplementedError` so they test the real `AzureBlobSink` behavior with mocked Azure SDK clients.
- [ ] Run `uv run pytest` and verify all tests pass offline.

## 4. Container App Job `Dockerfile`
- [ ] Update `Dockerfile` to use `ENTRYPOINT ["python", "src/main.py"]` and `CMD ["export"]` while keeping the multi-stage `uv` build and non-root runtime.

## 5. `README.md` Overhaul & OpenSpec Capability Index
- [ ] Add the Snyk PS disclaimer banner (`# ⚠️⚠️⚠️ Disclaimer: Use of this integration requires a PS scoping ticket. ⚠️⚠️⚠️`) at the top of `README.md`.
- [ ] Remove template/meta boilerplate (`TEMPLATE_VERSION 1.2.0`, OpenSpec workflow note) from Description and remove the four non-feature bullets from Features.
- [ ] Add Quick start and an Azure Container Apps scheduled job Deployment walkthrough (Container App Job secrets -> env vars for `SNYK_TOKEN`, Managed Identity + `Storage Blob Data Contributor`, optional Azure Files mount for config/state, sizing, replica timeout, logs) modeled on `data/tmp_context/sample/README.md`.
- [ ] Move local development installation, fake API smoke test, and testing instructions toward the end of `README.md`.
- [ ] Create `openspec/AGENTS.md` with the `Capability | Path | Description` table listing all canonical capabilities in `openspec/specs/<capability>/spec.md` (excluding active deltas until archived).

## 6. Security & Verification
- [ ] Run Snyk Open Source and Snyk Code scans on the updated dependencies and new code to confirm no high/critical vulnerabilities.
- [ ] Verify `uv run pytest` passes cleanly.

## 7. Archive (Human Step Only)
- [ ] Merge `openspec/specs/` only when archiving: do **not** copy or merge `openspec/changes/add-azure-blob-client/specs/*.md` into `openspec/specs/` during implementation; run `openspec archive add-azure-blob-client` (or project equivalent) to fold deltas into canonical specs, then add `azure-blob-client` to `openspec/AGENTS.md`.
