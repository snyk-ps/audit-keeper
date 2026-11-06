# Audit Keeper

## Description

Audit Keeper collects point-in-time Snyk application-security evidence so Ecolab can retain it for a SOC 2 Type II observation window. Snyk presents current state and does not keep the history an auditor needs; this application is the scheduled collector for that history.

This repository was created from the [Snyk PS Python project template](https://github.com/snyk-ps/project-template-python) at `TEMPLATE_VERSION` **1.2.0**. It targets Python 3.12+ with `uv`, a `src/` layout, and the conventions in [CONTRIBUTING.md](CONTRIBUTING.md).

The tree is the template scaffold: CLI entry point, package layout, tests, container build, and release workflow. Collectors and storage writes are not implemented yet. New behavior goes through OpenSpec before code changes (see `.cursor/rules/openspec.mdc`).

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

2. **Configure** the application per **[CONFIGURATION.md](CONFIGURATION.md)**. Load **secrets from environment variables** (for example **`SNYK_TOKEN`**); never commit credentials.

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

- Non-secret settings live in configuration files and/or environment variables documented in **[CONFIGURATION.md](CONFIGURATION.md)**. **Never** put API tokens or passwords in committed config.
- Precedence, file keys, env vars, and CLI flags: **[CONFIGURATION.md](CONFIGURATION.md)**.
- Application-specific keys will be added as collectors are specified. The only secret the scaffold requires is **`SNYK_TOKEN`**, and only when a command calls Snyk.

## Usage

From the repository root, after `uv sync`:

```bash
uv run python src/main.py --help
```

The scaffold parser accepts `--help` and exits 0. Subcommands will be added with each collector. Command-level detail belongs in **[CONFIGURATION.md](CONFIGURATION.md)**.

## Features

- CLI entry point at `src/main.py`.
- Package layout for commands, shared helpers, configuration, Snyk clients, and other integrations.
- pytest with `src` on the import path.
- Multi-stage container image that runs as a non-root user.
- GitHub Actions workflow that publishes that image to `ghcr.io` when a `v*.*.*` tag is pushed. Root `VERSION` is `0.1.0`.

## Testing

From the repository root:

```bash
uv run pytest
```

Add test runners and tools as dev dependencies in `pyproject.toml` and sync with uv. Layout and contributor expectations: **[CONTRIBUTING.md § Test layout](CONTRIBUTING.md#test-layout)**.

## Troubleshooting

Common errors, known issues, FAQ, and debugging tips. Link to **[CONFIGURATION.md](CONFIGURATION.md)** for configuration-specific mistakes (missing env vars, wrong file paths, and similar).

`uv run pytest` with no tests exits non-zero. The scaffold includes `tests/test_main.py` so a fresh checkout collects tests.

## Deployment

Where and how you deploy in production: environment variables, secrets, and runtime config.

`.github/template` is removed and root **`VERSION`** is **`0.1.0`**, so release automation is enabled for this application. Images built by **`release.yml`** are published to **`ghcr.io`** when a tag matching `v*.*.*` is pushed. Pull and run that image in your environment or wire the registry into Kubernetes, ECS, Azure Container Apps, or a pipeline container job.

Sizing, Dockerfile stages, and GitHub Actions: **[CONTRIBUTING.md § CI, releases, and containers](CONTRIBUTING.md#ci-releases-and-containers)**.

## More documentation

| Document | Audience |
| -------- | -------- |
| **[CONFIGURATION.md](CONFIGURATION.md)** | Full configuration reference: files, env vars, CLI flags, commands. |
| **[CONTRIBUTING.md](CONTRIBUTING.md)** | Project layout, OpenSpec, tests, CI/Docker, **`TEMPLATE_VERSION`**. |
