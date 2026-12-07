# Audit Keeper

## Description

Audit Keeper collects point-in-time Snyk application-security evidence so Ecolab can retain it for a SOC 2 Type II observation window. Snyk presents current state and does not keep the history an auditor needs; this application is the scheduled collector for that history.

This repository was created from the [Snyk PS Python project template](https://github.com/snyk-ps/project-template-python) at `TEMPLATE_VERSION` **1.2.0**. It targets Python 3.12+ with `uv`, a `src/` layout, and the conventions in [CONTRIBUTING.md](CONTRIBUTING.md).

This slice exports Snyk Code and Snyk Open Source issues, Group audit logs, and an inventory snapshot to CSV and JSON under a local directory, plus a manifest of sha256 hashes. Azure Blob delivery is a stub. New behavior goes through OpenSpec before code changes (see `.cursor/rules/openspec.mdc`).

## Table of contents

- [Installation and setup](#installation-and-setup)
- [Configuration](#configuration)
- [Usage](#usage)
- [Features](#features)
- [Testing](#testing)
- [Troubleshooting](#troubleshooting)
- [Deployment](#deployment)
- [More documentation](#more-documentation)

## Installation and setup

### Prerequisites

- **Python** 3.12+ and **[uv](https://docs.astral.sh/uv/getting-started/installation/)** for dependencies (`pyproject.toml`, `uv.lock`).
- A Snyk API token in **`SNYK_TOKEN`** when a command calls Snyk. Never commit the token.

### Development / local installation

Use this path to run the application on your workstation.

1. **Clone** the repository and install dependencies:

```bash
uv sync
```

`uv sync` installs the default **`dev`** dependency group (pytest). For a production-like environment without dev tools, use **`uv sync --no-dev`**. See **[CONTRIBUTING.md](CONTRIBUTING.md)**.

2. **Configure** the application per **[CONFIGURATION.md](CONFIGURATION.md)**. Copy `.env.example` to `.env` for local runs. `.venv` is the uv environment, not a place to store the token.

3. **Verify** the install:

```bash
uv run python src/main.py --help
uv run pytest
```

Optional: build and run the root **`Dockerfile`** locally to mirror production; image and CI notes are in **[CONTRIBUTING.md](CONTRIBUTING.md)**.

### Deployment / production installation

Use this path for production containers or scheduled jobs.

1. **Image:** build from this repo's **`Dockerfile`**, or pull a release image from **[GitHub Container Registry](https://docs.github.com/en/packages/working-with-a-github-packages-registry/working-with-the-container-registry)** (`ghcr.io`) after a version tag is pushed (see **[CONTRIBUTING.md § CI, releases, and containers](CONTRIBUTING.md#ci-releases-and-containers)**).
2. **Secrets:** inject via your platform's secret store, not in the image or committed config.
3. **Configuration:** mount or supply non-secret settings per **[CONFIGURATION.md](CONFIGURATION.md)**.

## Configuration

Settings, precedence, and every variable are in **[CONFIGURATION.md](CONFIGURATION.md)**. `SNYK_TOKEN` is the only secret. It comes from the environment or `.env`, never from the YAML file.

## Usage

From the repository root, after `uv sync`:

```bash
uv run python src/main.py --help
uv run python src/main.py check-config --offline
```

To run the exporter without a Snyk token, start the fake API and point the base URL at it. The fake server fabricates a Group, a few hundred issue rows, audit-log pages, and inventory. It listens on localhost only.

```bash
uv run python scripts/fake_snyk_api.py --port 8765
```

In another shell, from the repository root:

```bash
SNYK_TOKEN=fabricated \
SNYK_GROUP_ID=aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa \
SNYK_API_BASE=http://127.0.0.1:8765 \
uv run python src/main.py export --out ./out
uv run python src/main.py verify-manifest out/manifests/*/*/*/*/manifest.json --root ./out
```

`export` writes the issue CSVs, audit-log JSON and CSV, inventory CSVs, and `manifest.json`. `verify-manifest` recomputes each sha256. Changing any stored byte makes it fail. Command flags and exit codes are in **[CONFIGURATION.md](CONFIGURATION.md)**.

## Features

- `export` writes Snyk Code and Snyk Open Source issue CSVs, Group audit logs, and an Org, project, and target inventory snapshot.
- Each run gets its own directory. The original export file is stored unchanged. A manifest records sha256, size, and row counts.
- `verify-manifest` checks those hashes. `check-config` validates settings and can call `GET /rest/self`.
- `LocalSink` refuses to overwrite a path. `AzureBlobSink` validates its settings and then reports that upload is not implemented yet.
- pytest with `src` on the import path. The default suite uses the localhost fake API and does not call Snyk.
- Multi-stage container image that runs as a non-root user.
- GitHub Actions workflow that publishes that image to `ghcr.io` when a `v*.*.*` tag is pushed. Root `VERSION` is `0.1.0`.

## Testing

From the repository root:

```bash
uv run pytest
```

Add test runners and tools as dev dependencies in `pyproject.toml` and sync with uv. Layout and contributor expectations: **[CONTRIBUTING.md § Test layout](CONTRIBUTING.md#test-layout)**.

## Troubleshooting

Configuration errors name the variable and exit 1. See **[CONFIGURATION.md](CONFIGURATION.md)** for precedence and the Azure sink message.

`export` exits 2 when a collector fails and still writes the manifest with status `incomplete`. Exit 1 is a bad configuration, a usage error, or a fatal error. A 401 from `check-config` means the token was rejected for `SNYK_API_BASE`; a token from another region fails that way.

The export API allows 20 POSTs per hour. A run that would exceed that stops before the POST and prints the next allowed time. Audit-log watermarks live in `STATE_DIR`. A new machine, or a pipeline runner with an empty state directory, looks back `AUDIT_LOG_LOOKBACK_DAYS` (90 by default) again.

## Deployment

Where and how you deploy in production: environment variables, secrets, and runtime config.

`.github/template` is removed and root **`VERSION`** is **`0.1.0`**, so release automation is enabled for this application. Images built by **`release.yml`** are published to **`ghcr.io`** when a tag matching `v*.*.*` is pushed. Pull and run that image in your environment or wire the registry into Kubernetes, ECS, Azure Container Apps, or a pipeline container job.

Sizing, Dockerfile stages, and GitHub Actions: **[CONTRIBUTING.md § CI, releases, and containers](CONTRIBUTING.md#ci-releases-and-containers)**.

## More documentation

| Document | Audience |
| -------- | -------- |
| **[CONFIGURATION.md](CONFIGURATION.md)** | Full configuration reference: files, env vars, CLI flags, commands. |
| **[CONTRIBUTING.md](CONTRIBUTING.md)** | Project layout, OpenSpec, tests, CI/Docker, **`TEMPLATE_VERSION`**. |
