# ⚠️⚠️⚠️ Disclaimer: Use of this integration requires a PS scoping ticket. ⚠️⚠️⚠️

# Audit Keeper

## Description

**Audit Keeper** collects point-in-time **Snyk** application-security evidence so the customer can retain it for a SOC 2 Type II observation window. Snyk presents current state and does not keep the historical snapshots an auditor needs; this application is the scheduled collector for that history.

Each run exports Snyk Code and Snyk Open Source issues, Group audit logs, and an Org/project/target inventory snapshot to CSV and JSON, then writes a `manifest.json` containing sha256 digests, byte counts, and row counts. Evidence can be written to **Azure Blob Storage** (recommended for production via Managed Identity) or a local directory. Typical deployment is a **scheduled Azure Container App Job** running `export` on a daily cadence.

## Table of contents

- [Quick start](#quick-start)
- [Configuration](#configuration)
- [Usage](#usage)
- [Features](#features)
- [Deployment](#deployment)
  - [Minimum requirements (Azure Container Apps)](#minimum-requirements-azure-container-apps)
  - [Azure Container Apps: portal walkthrough (scheduled job)](#azure-container-apps-portal-walkthrough-scheduled-job)
- [Troubleshooting](#troubleshooting)
- [Local development and testing](#local-development-and-testing)
- [More documentation](#more-documentation)

## Quick start

**Deployment / production (Azure Container Apps)**

1. Pull a release image from **`ghcr.io`** (or build from this repo's **`Dockerfile`**). The image defaults to **`export`**.
2. Create a scheduled **Azure Container App Job** with **`SNYK_TOKEN`** stored as a Container App Job secret mapped to an environment variable, **`SNYK_GROUP_ID`**, **`OUTPUT_SINK=azure`**, **`AZURE_STORAGE_ACCOUNT_URL`**, and **`AZURE_CONTAINER`**.
3. Enable a **Managed Identity** on the job and grant it **Storage Blob Data Contributor** on the target Azure Storage account or container. See [Deployment](#deployment) for the full walkthrough.

**Development / local**

1. Clone the repo, run **`uv sync`**, and copy **`.env.example`** to **`.env`**.
2. Run **`uv run python src/main.py check-config --offline`** and **`uv run python src/main.py export --out ./out`**. See [Local development and testing](#local-development-and-testing).

## Configuration

Settings, precedence (CLI > environment > `.env` > optional YAML > defaults), and every supported variable are documented in **[CONFIGURATION.md](CONFIGURATION.md)**.

### Required environment variables (Azure Blob production run)

| Variable | Secret | Role |
| -------- | ------ | ---- |
| **`SNYK_TOKEN`** | Yes | Snyk API token. Inject via Container App Job secrets -> environment variable; never commit or put in YAML. |
| **`SNYK_GROUP_ID`** | No | Snyk Group UUID to export. |
| **`OUTPUT_SINK`** | No | Set to **`azure`** for Azure Blob Storage (default is **`local`**). |
| **`AZURE_STORAGE_ACCOUNT_URL`** | No | Target storage account URL, e.g. **`https://<account>.blob.core.windows.net`**. |
| **`AZURE_CONTAINER`** | No | Target blob container name. |
| **`SNYK_API_BASE`** | No | Snyk API origin (default **`https://api.us.snyk.io`**). Set for non-US regions. |

## Usage

CLI entry point:

```bash
uv run python src/main.py --help
```

| Command | Purpose |
| ------- | ------- |
| **`export`** | Run the selected collectors (`issues`, `audit-logs`, `inventory`), store outputs through the configured sink, and write `manifest.json` last. |
| **`verify-manifest`** | Recompute sha256 digests for every file listed in a local `manifest.json`. |
| **`check-config`** | Validate configuration and optionally verify `SNYK_TOKEN` against `GET /rest/self`. |

Command flags and exit codes are in **[CONFIGURATION.md](CONFIGURATION.md)**.

## Features

- **`export`** writes Snyk Code and Snyk Open Source issue CSVs, Group audit logs (JSON and CSV), and an Org, project, and target inventory snapshot.
- **Immutable runs with integrity manifests:** each run writes under its own UTC date and `run_id` prefix, refuses to overwrite existing files or blobs, and commits `manifest.json` last with sha256 digests, sizes, and row counts.
- **Azure Blob Storage delivery:** uploads directly to Azure Blob Storage using **`DefaultAzureCredential`** (Managed Identity on Azure Container Apps) with overwrite disabled (`If-None-Match: *`) and `run_id` / `sha256` blob metadata.
- **`verify-manifest`** recomputes stored hashes to detect tampering; **`check-config`** validates settings and can verify Snyk API authentication.

## Deployment

This section is the **Azure-oriented runbook** for running Audit Keeper as a **scheduled Azure Container App Job** using images published to **`ghcr.io`** (no Key Vault and no Bicep/Terraform required).

### Minimum requirements (Azure Container Apps)

| Area | Recommendation |
| ---- | -------------- |
| **Schedule** | **Daily** (for example `0 2 * * *` UTC) or per your SOC 2 evidence cadence. |
| **CPU / memory** | Start with **0.5 vCPU** and **1.0 GiB** memory; increase for very large Groups. |
| **Replicas** | **1** (avoid overlapping runs). |
| **Replica timeout** | Set **`replicaTimeout`** above your longest expected export (default is **30 minutes**; the Export API poll timeout defaults to 45 minutes, so **3600 seconds** is a sensible starting point). |
| **Networking** | Outbound **HTTPS** to your Snyk API host (`SNYK_API_BASE`) and your Azure Storage blob endpoint (`AZURE_STORAGE_ACCOUNT_URL`). |
| **Secrets** | Store **`SNYK_TOKEN`** as a **Container App Job secret** and map it to the **`SNYK_TOKEN`** environment variable. |
| **Identity** | Enable **System-assigned Managed Identity** on the job and assign **Storage Blob Data Contributor** on the target storage account or container. |

### Azure Container Apps: portal walkthrough (scheduled job)

Use a **Container App Job** with a **Schedule** trigger (cron), not an HTTP Container App. The image defaults to **`export`**, so no command override is needed.

#### A. Prepare the Azure Storage container

1. Open or create a **Storage account** (Standard, StorageV2, LRS/ZRS per policy).
2. Under **Data storage** -> **Containers** -> **+ Container**, create a private container for evidence (for example `snyk-audit-evidence`).
3. Note the **Blob service endpoint** (`https://<account>.blob.core.windows.net`) and container name.
4. *(Optional)* If you want to persist **`STATE_DIR`** (audit-log watermarks and Export API rate-limit state) or supply a YAML config file, also create an **Azure File share** under **Data storage** -> **File shares** and link it to your Container Apps environment as an **Azure Files** volume mount. Without a persistent `STATE_DIR`, each run looks back `AUDIT_LOG_LOOKBACK_DAYS` (90 days by default).

#### B. Create the Container App Job (scheduled)

1. Portal search: **Container App Jobs** -> **Create**.
2. **Basics:** choose subscription, resource group, job name (e.g. `audit-keeper-export`), region, and your **Container Apps environment**.
3. **Job details:**
   - **Trigger type:** **Scheduled**
   - **Cron expression:** five-field UTC schedule (e.g. `0 2 * * *` for 02:00 UTC daily).
   - **Replica timeout:** e.g. `3600` seconds.
4. **Container:**
   - **Image source:** **Docker Hub or other registries** (or ACR if mirrored).
   - **Registry:** `ghcr.io`, image `<org>/audit-keeper:<tag>` (pin a release tag or digest).
   - **CPU / memory:** **0.5 CPU**, **1.0 Gi**.
   - Leave **Command** / **Args** blank to use the image default (`export`).

#### C. Secrets and environment variables

Open the job -> **Settings** -> **Secrets** and add:

| Secret name | Value |
| ----------- | ----- |
| `snyk-token` | Your Snyk Group API token |

On the container **Environment variables**, add:

| Variable | Source / Value |
| -------- | -------------- |
| `SNYK_TOKEN` | Reference secret `snyk-token` |
| `SNYK_GROUP_ID` | Your Snyk Group UUID |
| `OUTPUT_SINK` | `azure` |
| `AZURE_STORAGE_ACCOUNT_URL` | `https://<account>.blob.core.windows.net` |
| `AZURE_CONTAINER` | `snyk-audit-evidence` |
| `SNYK_API_BASE` | *(Optional)* Regional Snyk API origin if not `https://api.us.snyk.io` |

#### D. Enable Managed Identity and grant Blob RBAC

1. On the **Container App Job**: **Identity** -> turn on **System assigned** -> **Save**.
2. On the target **Storage account** (or container): **Access Control (IAM)** -> **Add role assignment** -> **Storage Blob Data Contributor** -> assign to the job's managed identity.

#### E. Test and inspect logs

1. Open the job -> **Execution history** -> **Run now** to trigger a manual test run.
2. Open **View logs** (or **Log Analytics** `ContainerAppConsoleLogs_CL` on the environment). Audit Keeper emits single-line JSON logs with `SNYK_TOKEN` redacted and `azure.*` SDK logs quieted to `WARNING`.
3. Confirm exit code **`0`** and verify the uploaded files and `manifests/YYYY/MM/DD/<run_id>/manifest.json` in your blob container.

**`docker run` example** (for local container verification):

```bash
docker run --rm \
  -e SNYK_TOKEN \
  -e SNYK_GROUP_ID \
  -e OUTPUT_SINK=local \
  -v "$(pwd)/out:/app/out" \
  ghcr.io/<org>/audit-keeper:<tag>
```

Override the default `export` command by appending another subcommand, for example `check-config --offline`.

## Troubleshooting

- **Exit code `1`:** Configuration error, usage error, or fatal error. Missing/invalid settings name the variable without printing secret values.
- **Exit code `2`:** One or more collectors failed; `manifest.json` is still written with `"status": "incomplete"`.
- **Snyk HTTP `401`:** `SNYK_TOKEN` is invalid, expired, or belongs to a different Snyk region than `SNYK_API_BASE`.
- **Azure Blob `403` / `AuthorizationPermissionMismatch`:** Confirm the Container App Job's Managed Identity is enabled and has **Storage Blob Data Contributor** on the target storage account or container.
- **Export API rate limit:** The Snyk Export API allows 20 POSTs per hour. A run that would exceed that stops before posting and reports the next allowed time.
- **Audit-log lookback resets:** Watermarks live in `STATE_DIR`. A stateless runner with an empty `STATE_DIR` looks back `AUDIT_LOG_LOOKBACK_DAYS` (90 days by default).

## Local development and testing

### Prerequisites

- **Python** 3.12+ and **[uv](https://docs.astral.sh/uv/getting-started/installation/)** for dependencies (`pyproject.toml`, `uv.lock`).
- A Snyk API token in **`SNYK_TOKEN`** when calling Snyk (or use the local fake API below).

### Setup

```bash
uv sync
cp .env.example .env
uv run python src/main.py --help
uv run python src/main.py check-config --offline
```

### Smoke test against the local fake API

Start the fake Snyk API (listens on localhost only):

```bash
uv run python scripts/fake_snyk_api.py --port 8765
```

In another shell:

```bash
SNYK_TOKEN=fabricated \
SNYK_GROUP_ID=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa \
SNYK_API_BASE=http://127.0.0.1:8765 \
uv run python src/main.py export --out ./out
uv run python src/main.py verify-manifest out/manifests/*/*/*/*/manifest.json --root ./out
```

### Running unit tests

```bash
uv run pytest
```

The default test suite runs completely offline against mocks and the localhost fake API.

## More documentation

| Document | Audience |
| -------- | -------- |
| **[CONFIGURATION.md](CONFIGURATION.md)** | Full configuration reference: files, env vars, CLI flags, commands. |
| **[CONTRIBUTING.md](CONTRIBUTING.md)** | Project layout, OpenSpec workflow, tests, CI/Docker. |
