# Audit Keeper: Requirements Gap Analysis & OpenSpec Roadmap

Living reference tracking how `Audit_Keeper` compares against Ecolab's SOC 2 Type II compliance reporting requirements, Ecolab's 2026-12-01 answers, and technical patterns established across Ecolab's Snyk integrations. Use this document to prioritize work, track open API/client verifications, and seed `/opsx:propose` prompts.

---

## 1. Sync & Repo Baseline

- **Last updated (UTC):** `2026-12-11`
- **Repository baseline:** `main` @ `3890d34` (PR #1 merged: `/rest/` pagination prefix fix; `uv run pytest`: **91 passed**; Snyk Code on `src/` and `scripts/`: 0 issues in test org; Snyk Open Source on `uv.lock`: 0 open high/critical, 1 accepted ignore in `.snyk` for `httpx 0.28.1` expiring `2027-03-07`)
- **Active OpenSpec change:** `add-snyk-csv-exporter` (**57/60 tasks complete**; open: `14.1`–`14.2` live Group run & VERIFY findings, `15.1` archive into `openspec/specs/`)
- **Confluence sources reviewed on `2026-12-11`:**
  - `Ecolab - Technical Wiki` (page `4289953908`, v1 `2026-01-27`) — unpopulated template.
  - `Ecolab SoC2 Compliance Reporting` (live doc `5237866573`, updated `2026-12-03`) — current overview, assumptions, FR summary, and phase plan.
  - `Ecolab SOC2: Requirements Register` (page `5250744527`, v3 `2026-10-14`) — **note:** Confluence page is behind the `2026-12-03` override table recorded in `5237866573` and `5432639489`.
  - `Ecolab SOC2: Ecolab Answers 2026-12-01 and Deliverable Impact` (page `5432639489`, v1 `2026-12-03`) — authoritative post-Dec-1 deltas.
  - `Ecolab Azure Boards Integration` (`4289986616`) & `Ecolab Azure Boards Integration Status` (`4661215314`, v21 `2026-08-25`) — established technical patterns in Ecolab's Azure environment.

---

## 2. Client Technical Context (Lessons from Prior Ecolab Delivery)

Technical patterns already proven in Ecolab's environment (from the Azure Boards integration and kickoff/Dec-1 confirmations) that shape `Audit_Keeper` design choices:

1. **Snyk Tenant & Scale:** SNYK-US-02 (`https://api.us.snyk.io`, region-bound tokens), 350+ Orgs, 14K+ projects. One Snyk Org can span multiple repositories/projects.
2. **Runtime & Cloud Architecture (confirmed 2026-12-01):** Ecolab owns the Azure tenant and runs Snyk-built container images as **Azure Container Apps (ACA) Jobs**, pulling updates from a Snyk-published image into **Ecolab's ACR**. Secrets live in **Azure Key Vault**; storage access uses **Managed Identity** (`DefaultAzureCredential`). ADO and GitHub Actions deployment guides are no longer needed.
3. **Working State Pattern:** WORM Blob containers cannot hold mutable checkpoints or staging state. Prior Ecolab production work uses **Azure Table Storage** (with `DefaultAzureCredential`, SQLite/local file for dev/test) for mutable state; either Azure Table Storage or a separate non-WORM Blob container fits here.
4. **Monitoring & Alerting Pattern:** Ecolab uses **Azure Monitor + Action Groups + log-based Kusto alerts** rather than in-app alert rules or IaC alert templates. Application code emits structured JSON per logical HTTP call and a single terminal `run_summary` JSON log line (duration, outcome, `run_id`, collector statuses) so operators can alert on failures, latency, or missed weekly runs.
5. **SCM Origins:** Ecolab uses **Azure Repos**, **GitHub / GitHub Enterprise**, and **BitBucket** (origin allow-list must be config-driven without rebuild). Prior Ecolab experience noted `github-enterprise` vs `github` origin strings—verify exact Export/Projects API origin values (`V-4`). CLI-origin projects and ADO/GitHub Actions pipeline-run scans are explicitly **excluded**.
6. **Snyk API Nuances:** REST Issues API does not expose a single clean `product` field (`attributes.type` overlaps across products), whereas the Export API supports `product_name` filtering—validating our Export-first architecture for findings.
7. **Local Developer Friction:** Zscaler TLS interception affects **local workstation runs only**, not Azure Container Apps jobs. Document `SSL_CERT_FILE` / custom CA bundle handling for local testing.
8. **Scope Discipline:** Prior Ecolab work accumulated many post-FR enhancements. Keep every scope change behind an explicit OpenSpec proposal and maintain a clear design-alignment / out-of-scope record.

---

## 3. Requirement-to-Code Coverage Matrix

Status key:
- **Implemented** — Built and unit/integration-tested against the fake server (may still need live API verification).
- **Partial** — Foundation exists, but key post-2026-12-01 scope or Azure integration is missing.
- **Missing** — Not yet implemented (formerly a non-goal or deferred to a follow-up change).
- **Platform Limit** — Cannot be satisfied as stated from Snyk customer-facing APIs.
- **Deferred** — Explicitly out of v1/current scope.

### Phase 0 — Discovery & Interim Capture

| ID | Requirement (post-2026-12-01) | Status | Current Code / Evidence | Target OpenSpec Change |
|---|---|---|---|---|
| `P0-FR-1` / `P0-FR-2` | Audit framework, TSC categories, observation window dates, control IDs | **Open (Client)** | N/A (governance inputs) | N/A (client confirmation) |
| `P0-FR-3` | Whole Group in scope (no subset list); sandbox/deactivated handling open | **Implemented** | `SNYK_ORG_IDS` defaults to empty = all Orgs (`src/config/settings.py:40`) | Verify sandbox/deactivated policy (`E-new`) |
| `P0-FR-4` | Validate Snyk API fit (`V-1`..`V-6`) | **Partial** | `GET /self`, Group Orgs, Projects (`expand=target` = 200), and `/rest/` pagination verified live on Aperture Science; Export, Audit Logs, Ignores/Approver unverified live | Complete `add-snyk-csv-exporter` task `14.1`–`14.2` + `V-1`..`V-6` |
| `P0-FR-5` / `D9` | Start interim scheduled capture of audit logs & weekly issues | **Partial** | CLI collectors exist locally; blocked on Azure sink (`D6`) and Ecolab token/storage (`F1`) | `add-azure-blob-sink-and-state` + `split-audit-log-job` |
| `P0-FR-6` | Azure environment (ACA job, Key Vault, ACR, Managed Identity; WORM/working store details open) | **Partial** | `Dockerfile` builds non-root container; `AzureBlobSink` is a stub (`src/integrations/azure_sink.py`) | `add-azure-blob-sink-and-state` |

### Phase 1 — Scan Snapshots to Vault (MVP, expanded 2026-12-01)

| ID | Requirement (post-2026-12-01) | Status | Current Code / Evidence | Target OpenSpec Change |
|---|---|---|---|---|
| `P1-FR-1` / `P1-FR-2` / `P1-FR-12` | Point-in-time findings for Snyk Code and Snyk Open Source only | **Implemented** | `src/snyk/collectors/issues.py`, `SNYK_PRODUCTS` default `Snyk Code,Snyk Open Source` | Verify live (`V-3`) |
| `P1-FR-3` / `P1-FR-3a` | Automatic schedule: daily pull, one weekly WORM snapshot; 1–2 days late OK; no missed week | **Missing** | Single-run CLI only (`src/commands/export.py`); no staging vs weekly-promotion logic | `add-weekly-promotion-and-alerting` |
| `P1-FR-4` / `D12` / `D13` | CSV, PDF, and JSON all required per target, per product; Export CSV is evidence of record; derived formats carry own hash + pointer to source CSV | **Partial** | Unmodified Group CSV only (`src/snyk/collectors/issues.py`); no JSON or PDF renditions; `FileEntry` lacks `source_path`/`source_sha256` (`src/common/manifest.py:13`) | `add-per-target-multi-format-export` |
| `P1-FR-5` | Partition by `{product}/{org}/{target}/YYYY/MM/DD/` per repository (Snyk target), separate per product; retain Group master CSV | **Partial** | Only Group path + optional `--split-by-org` (`src/integrations/paths.py:51`, `src/snyk/collectors/issues.py:229`); no target/repo split | `add-per-target-multi-format-export` |
| `P1-FR-6` / `D6` | Write to WORM Azure Blob (3-year retention proposed), never overwrite/delete, unique run ID per path | **Partial** | `LocalSink` enforces `xb` no-overwrite + unique `run_id`; `AzureBlobSink` is a stub (`src/integrations/azure_sink.py`) | `add-azure-blob-sink-and-state` |
| `P1-FR-7` / `D5` / `D7` | Per-run manifest (hashes, sizes, counts, timestamps, tool version) + `verify-manifest` | **Partial** | `src/common/manifest.py`, `src/commands/verify_manifest.py` work for local files; needs Azure Blob verification, derived source-hash lineage, and per-job manifests | `add-azure-blob-sink-and-state`, `add-per-target-multi-format-export` |
| `P1-FR-8` | Log every run and API call; alert on failed or missing runs | **Partial** | Structured per-HTTP-call JSON logs exist (`src/snyk/client.py:271`); missing terminal `run_summary` event and Azure Monitor Kusto alerting runbook | `add-weekly-promotion-and-alerting` |
| `P1-FR-9` / `P1-FR-11` / `P1-FR-13` | Config-driven origin allow-list (Azure Repos, GitHub, BitBucket; editable without rebuild); exclude CLI & pipeline-run scans | **Implemented** | `SNYK_PROJECT_ORIGINS` list in env/YAML (`src/config/settings.py:44`, `src/snyk/export_api.py`, `src/snyk/inventory_api.py`) | Verify exact origin strings (`V-4`) and update `.env.example` / defaults |
| `P1-FR-10` | Scale: 350+ Orgs, 14K+ projects, rate limits, retries | **Implemented** | Tenacity retries with `Retry-After`, 20 POST/hr budget guard, bounded concurrency (`INVENTORY_CONCURRENCY=5`), collector deadlines | Stress-test runtime & memory at scale (`V-5`, `V-6`) |
| `P1-FR-14` | Full issue state snapshot (open, fixed, ignored) | **Implemented** | `SNYK_ISSUE_STATUSES` defaults to empty (all states); `SNYK_INTRODUCED_FROM=2015-01-01` | Confirm Export returns resolved & ignored rows live (`V-3`) |
| `P1-FR-15` / `D14` | Historical data from day 1 of Ecolab onboarding (>1 year) | **Platform Limit** | Snyk APIs expose current state + ~90d audit logs; first snapshot captures lifecycle timestamps (`FIRST_INTRODUCED`, `LAST_RESOLVED`, `LAST_IGNORED`) only | Out of code scope — document limits in writing (`R1`) |

### Phase 2 — Full Audit Evidence (Core after 2026-12-01)

| ID | Requirement (post-2026-12-01) | Status | Current Code / Evidence | Target OpenSpec Change |
|---|---|---|---|---|
| `P2-FR-1` / `P2-FR-6` / `P2-FR-11` / `D3` | All audit-log event categories, captured as a **separate ACA job** with **separate storage & identity**, 90-day initial lookback | **Partial** | `src/snyk/collectors/audit_logs.py` collects all events, raw JSON + CSV, watermarks, 90d lookback; not yet split into dedicated job config/deployment/sink/state | `split-audit-log-job` |
| `P2-FR-2` / `P2-FR-10` / `D10` | All ignore fields (reason, expiry, actor, date) **plus approval record** (Ignore Approval Workflow enabled) | **Missing** | Not implemented (was a non-goal in `add-snyk-csv-exporter`) | `add-ignores-with-approvals` (blocked on `V-1`, `V-2`) |
| `P2-FR-3` / `P2-FR-9` / `D11` | MTTR measured independently of SLAs (intervals per finding + severity/product aggregates); optional SLA thresholds by severity in config | **Missing** | Not implemented (was a non-goal in `add-snyk-csv-exporter`) | `add-mttr-and-sla-reporting` |
| `P2-FR-4` / `D4` | Org, project, and target inventory snapshot each run | **Implemented** | `src/snyk/collectors/inventory.py` writes `orgs.csv`, `projects.csv`, `targets.csv` with row counts in manifest (`inventory.py:216`); verified live on Aperture Science | Reconcile inventory targets against per-target issue files in `add-per-target-multi-format-export` |
| `P2-FR-5` | Per-file hashes in manifest; optional signed manifest | **Partial** | Per-file sha256 + bytes implemented; optional manifest signing not implemented | Optional extension in `add-per-target-multi-format-export` or follow-up |
| `P2-FR-7` | Auditor-facing evidence guide (paths, sampling, completeness) | **Missing** | Not yet authored | `add-weekly-promotion-and-alerting` (docs deliverable) |
| `P2-FR-8` / `D13` | Per-target PDF rendition generated from stored CSV (own hash, labelled derived) | **Missing** | Not implemented (was a non-goal in `add-snyk-csv-exporter`) | `add-per-target-multi-format-export` |

### Phase 3 — Deferred / Future Extensions

| ID | Requirement | Status | Notes |
|---|---|---|---|
| `P3-FR-1`..`P3-FR-4` | DAST (API & Web), Container, IaC, Secrets, SBOM | **Deferred** | Out of v1 scope (Container & Secrets confirmation still open in `B2`) |
| `P3-FR-5` | Kibana dashboard on Elasticsearch over captured data | **Deferred** | Later reporting view over stored evidence, not evidence of record |

### Non-Functional Requirements

| ID | Requirement | Status | Current Code / Evidence | Target OpenSpec Change |
|---|---|---|---|---|
| `NFR-1` | Runs in Ecolab's Azure tenant; no Ecolab data stored by Snyk | **Partial** | Containerized CLI writes directly to configured sink; needs `AzureBlobSink` | `add-azure-blob-sink-and-state` |
| `NFR-2` | Secrets in Azure Key Vault; Managed Identity to storage; least-privilege Snyk token | **Partial** | `SNYK_TOKEN` read from env (compatible with ACA Key Vault secret refs), redacted in logs; Managed Identity not yet wired | `add-azure-blob-sink-and-state` |
| `NFR-3` / `D8` | Architecture, API mapping, ACA deployment, troubleshooting docs | **Partial** | `README.md` and `CONFIGURATION.md` cover local CLI; missing ACA Job deployment guide (two jobs, Key Vault, ACR, Managed Identity) & runbook | `add-azure-blob-sink-and-state`, `add-weekly-promotion-and-alerting` |
| `NFR-4` | Support boundary & error/troubleshooting guide | **Missing** | Needs troubleshooting error catalog and operational handoff docs | `add-weekly-promotion-and-alerting` |
| `NFR-5` | Snyk-built container image pulled into Ecolab ACR, run as ACA Jobs | **Partial** | Multi-stage non-root `Dockerfile` + GHCR workflow exist; image publication/release policy (`I-8`) and acceptance rules (`E4`) open | `add-azure-blob-sink-and-state`, `split-audit-log-job` |
| `NFR-6` | Region SNYK-US-02 (`https://api.us.snyk.io`) | **Implemented** | Default `SNYK_API_BASE` in `src/config/settings.py:38` | Done |
| `NFR-7` | Zscaler CA handling for local runs only | **Missing** | Standard `httpx` trust store used; needs `SSL_CERT_FILE` / CA bundle config or documented local guidance | `add-azure-blob-sink-and-state` or small config chore |
| `NFR-8` | Mutable working store separate from WORM vault (checkpoints, budget, staging) | **Missing** | `StateStore` (`src/common/state.py`) is local filesystem only | `add-azure-blob-sink-and-state` |

---

## 4. Verification & Open Decision Tracker

Close these before proposing or locking dependent specs.

### Snyk-Side Live Verifications

| ID | Question to Verify | Status | Result / Impact |
|---|---|---|---|
| `V-1` | Where do Open Source & Code ignore details (reason, expiry, actor, date) and **Ignore Approval Workflow reviewer identity** live? (Code Policies `review`, V1 ignores, or Audit Logs?) | **Open** | Blocks `add-ignores-with-approvals` (`D10`) |
| `V-2` | Does Group `audit_logs/search` include child-Org events, and where does `actor` appear in live responses? | **Partially verified (`2026-12-14`)**: run `20261214T152631Z-0c2930` returned 1,299 Group events over 90 days. 1,285 carry `org_id`, so child-Org events appear in the Group scope. The actor is a top-level `user_id` (299 rows). Per-Org search and actor values inside `content` were not exercised live. | Determines `AUDIT_LOG_INCLUDE_ORGS` default and `D10` approver correlation |
| `V-3` | Export API live behavior: exact `results[]` URL key; whether `introduced.from` returns `Open`, `Resolved`, and `Ignored` rows; whether native JSON format is supported; column header casing | **Partially verified (`2026-12-14`)**: (a) job completion is `200` running, then `303` with empty body, and the result fetch then succeeds. (b) Default filters return 1,512 `Open` and 5 `Resolved` rows. No `Ignored` row appeared in this sample, so `Ignored` is unconfirmed. (c) Header is 88 uppercase columns: the documented 86 plus `PROJECT_DELETED_AT` and `GROUP_DELETED_AT`. Column order differs from the documented order. (d) Row counts match `row_count` for all 4 files (1,517 rows). (e) The `results[]` key name is not logged, so it is still open. (f) Native JSON was not tested. | Closes `add-snyk-csv-exporter` task `14.1`–`14.2` (partially) and shapes `D12` |
| `V-4` | Exact `project_origin` strings for Azure Repos, GitHub, GitHub Enterprise (`github` vs `github-enterprise`), BitBucket (`bitbucket-cloud` vs `bitbucket-server`), and CLI/pipeline scans | **Partially verified (`2026-12-14`)**: the Aperture Group sample contains `github` (673 rows) and `github-cloud-app` (844 rows). Azure Repos, GitHub Enterprise, and BitBucket did not appear in this Group, so they remain open. | Locks default `SNYK_PROJECT_ORIGINS` allow-list; `github-cloud-app` must be added if it is in scope |
| `V-5` | Inventory pagination & performance across 350+ Orgs / 14K+ projects; `expand=target` behavior | **Partially Verified (`2026-12-07`)** | `expand=target` returned HTTP 200 live on Aperture Science; `/rest/` pagination bug fixed in PR #1. Scale still untested. |
| `V-6` | ACA Job max execution time vs Export polling + per-target PDF rendering across thousands of targets | **Open** | Decides single-job vs staged execution in `add-per-target-multi-format-export` |
| `V-7` | Verify `ASSET_ID` / target join key in Export CSV for mapping findings to Snyk targets (`{product}/{org}/{target}/...`) | **Verified (`2026-12-14`), with correction**: `ASSET_ID` (32-character value) matches no inventory project or target ID, so it is not the join key. The join key is `PROJECT_PUBLIC_ID` → inventory `projects.project_id` → `projects.target_id` → `targets.target_id`. All 22 distinct projects in the sample resolve to 8 targets. Re-checked against inventory run `20261214T164736Z-d80286` (3 Orgs, 73 projects, 13 targets, `verify-manifest` passed). | Shapes per-target split algorithm in `add-per-target-multi-format-export` |
| `V-8` | Security hygiene before delivery: revisit `.snyk` ignore for `SNYK-PYTHON-HTTPX-23352778` (expires `2027-03-07`) and re-run Snyk Code in delivery org | **Open** | Required before client handover |

### Client Confirmations Pending (`E-new`)

- Sandbox and deactivated project inclusion/exclusion (`B6`).
- Azure storage provisioning owner, WORM locked vs unlocked, and non-WORM working store choice (`E1`).
- MTTR formula confirmation (proposed default: `FIRST_INTRODUCED` to `LAST_RESOLVED`, per finding, excluding open findings from completed MTTR while reporting age of open findings separately) and initial SLA thresholds (`A7`).
- PDF content expectation: per-target detailed findings table vs per-target executive summary + table, and header-only/empty-report handling for zero-finding targets (`C3`, `D5`).
- Folder naming / slug conventions and run-ID path segment (`C4`, `C5`).
- Image acceptance rules (`E4`), alert destination (`E6`), and interim capture token + storage target (`F1` — time-critical for 90-day audit logs).

---

## 5. Prioritized OpenSpec Change Queue

Work strictly in this order so each change builds on verified API facts and unblocks time-critical capture first.

| Priority | OpenSpec Change Name | Purpose | Key Prerequisites |
|---|---|---|---|
| **0 (Active)** | `add-snyk-csv-exporter` | Complete live verification (`14.1`–`14.2`) on a test Group (then Ecolab), record findings in `design.md`, and run `/opsx:archive` (`15.1`) to populate canonical `openspec/specs/`. | Enterprise test Group token with Export + Audit Logs + Ignore Approval enabled |
| **1 (Urgent)** | `add-azure-blob-sink-and-state` | Implement `AzureBlobSink` (`DefaultAzureCredential`, `If-None-Match: *`, WORM-compatible, blob metadata), durable non-WORM working state (`StateStore` on Azure Table or Blob), `verify-manifest` against Azure Blob, Key Vault/ACA deployment docs, and local Zscaler CA doc. | None (unblocked by 2026-12-01 answers; E1 clarifies working store preference) |
| **2 (Urgent)** | `split-audit-log-job` | Package audit-log collection as an independent ACA job configuration with its own sink, state, Managed Identity, manifest, and schedule so interim 90-day audit-log capture can start immediately. | Change #1; `V-2` |
| **3 (Core MVP)** | `add-per-target-multi-format-export` | Partition findings per Snyk target (`{product}/{org}/{target}/YYYY/MM/DD/{run_id}/`) alongside Group master CSV; add JSON and PDF renditions with `source_path`/`source_sha256` manifest lineage; extend `verify-manifest`; reconcile against inventory targets. | Change #1; `V-3`, `V-4`, `V-6`, `V-7`, `C3`/`D5` |
| **4 (Core P2)** | `add-ignores-with-approvals` | Collect all ignored/suppressed issues with justification, expiry, actor, timestamp, and **approver identity** into WORM storage with manifest entries. | Change #1; `V-1`, `V-2` |
| **5 (Core P2)** | `add-mttr-and-sla-reporting` | Compute MTTR intervals per finding and aggregates by severity/product independently of SLAs, with optional config-driven SLA threshold overlay. | Change #3 (uses full-state snapshots); `A7` formula confirmation |
| **6 (Operational)** | `add-weekly-promotion-and-alerting` | Daily-pull staging with weekly WORM vault promotion (no-op once week is complete, retry on failure), terminal `run_summary` JSON log event, Azure Monitor Kusto alerting runbook, and auditor-facing evidence guide. | Changes #1–#5; `E6` |

---

## 6. Seed Prompts for `/opsx:propose`

Copy and refine the relevant block below when starting the next change with `/opsx:propose <change-name>`. Update prerequisites with verified findings before proposing.

### Seed 1: `add-azure-blob-sink-and-state`

```text
/opsx:propose add-azure-blob-sink-and-state

Implement production Azure delivery and durable working state for Audit Keeper (D6, NFR-1, NFR-2, NFR-5, NFR-7, NFR-8, P1-FR-6).

Scope:
- Implement `AzureBlobSink` in `src/integrations/azure_sink.py` behind the existing `OutputSink` protocol:
  - Authenticate via `DefaultAzureCredential` (Managed Identity in Azure Container Apps; no storage account keys).
  - Enforce append-only, WORM-safe writes using `If-None-Match: *` (overwrite disabled); fail on collision.
  - Stream bytes while computing sha256 and byte count; attach `run_id` and `sha256` blob metadata; commit manifest last.
  - Add Azure SDK packages (`azure-identity`, `azure-storage-blob`, and `azure-data-tables` if Table Storage is chosen) under the reserved `[project.optional-dependencies] azure` extra and verify clean Snyk Open Source scans.
- Introduce a `StateBackend` abstraction for `StateStore` (`src/common/state.py`) with:
  - `LocalStateBackend` (existing atomic JSON files for local dev/tests).
  - Azure non-WORM working store backend (separate container or Azure Table Storage, configurable via `STATE_BACKEND` / `AZURE_STATE_*`) for watermarks and the rolling-hour Export POST budget with optimistic concurrency / ETag locking.
- Extend `verify-manifest` to read manifests and blobs from Azure Blob Storage when `OUTPUT_SINK=azure` (or via a `--sink` flag).
- Document Azure Container Apps Job deployment (Managed Identity RBAC roles: Storage Blob Data Contributor / write-only scope on vault, Key Vault secret references for `SNYK_TOKEN`, ACR image pull) and local Zscaler CA bundle usage (`SSL_CERT_FILE`).
- Unit tests with mocked/in-memory Azure clients (no live Azure calls in default pytest suite) and optional Azurite integration test.

Non-goals:
- Separate audit-log job packaging, per-target splitting, JSON/PDF renditions, ignores, MTTR, or weekly promotion logic.
```

### Seed 2: `split-audit-log-job`

```text
/opsx:propose split-audit-log-job

Support running Audit Keeper's audit-log collector as an independent Azure Container Apps Job with dedicated storage, state, identity, and manifest (D3, D9, P2-FR-1, P2-FR-6, P2-FR-11).

Scope:
- Support distinct job profiles or dedicated CLI subcommand/entrypoint (e.g., `export --collectors audit-logs` or `audit-log-job` profile) with independent `OUTPUT_SINK`, `AZURE_STORAGE_ACCOUNT_URL`, `AZURE_CONTAINER`, `STATE_*`, and `AUDIT_LOG_*` settings so the audit-log job never shares a storage account or identity with the findings job.
- Confirm and apply `V-2` findings (whether Group search covers child-Org events, default `AUDIT_LOG_INCLUDE_ORGS`, and confirmed `actor` extraction paths).
- Ensure zero event-category filtering (all Snyk audit-log events retained), raw JSON pages as evidence of record, flattened CSV as derived rendition with source hash pointer, and safe 90-day initial backfill on first run.
- Provide an ACA Job deployment template and interim-capture runbook so audit-log capture can start ahead of full MVP.
- Unit and integration tests verifying job isolation, independent watermarks, and manifest output.

Non-goals:
- Findings export changes, ignores collector, MTTR, or PDF/JSON findings renditions.
```

### Seed 3: `add-per-target-multi-format-export`

```text
/opsx:propose add-per-target-multi-format-export

Deliver per-target (repository) findings reports in CSV, JSON, and PDF for Snyk Code and Snyk Open Source, while keeping the unmodified Group Export CSV as the evidence of record (D2, D5, D7, D12, D13, P1-FR-4, P1-FR-5, P1-FR-13, P2-FR-8).

Prerequisites to fill in before applying:
- V-3: Native Export JSON support and full-state (`Open`, `Resolved`, `Ignored`) confirmation.
- V-4: Exact `project_origin` strings for Azure Repos, GitHub / GitHub Enterprise, and BitBucket.
- V-6 / V-7: Confirmed Export-to-target join key (`ASSET_ID` vs inventory join) and runtime budget for thousands of targets.
- C3 / D5: Confirmed empty-repo file behavior and approved PDF layout.

Scope:
- Partition Group Export CSV by Snyk target under `{product}/{org_slug}/{target_slug}/YYYY/MM/DD/{run_id}/`, separate for `code` and `open-source`, while retaining the unmodified Group master CSV as evidence of record.
- Reconcile split outputs against the inventory snapshot (`targets.csv` / `projects.csv`) and record row-conservation checks in the manifest.
- Generate JSON (native if Export supports it, otherwise derived from stored CSV) and PDF renditions per target from the stored CSV using a Snyk-clean library, with bounded memory and throughput suitable for ACA Job time limits.
- Extend manifest `FileEntry` (`src/common/manifest.py`) with `source_path` and `source_sha256` on every derived file (`derived: true`), and extend `verify-manifest` to validate derived files and their source-hash references.
- Update `.env.example` and `CONFIGURATION.md` with confirmed SCM origin allow-list defaults (Azure Repos, GitHub, BitBucket) and format switches.
- Tests covering multi-line CSV conservation across targets, slug collision/traversal safety, JSON/PDF reconciliation to source CSV, and manifest verification.

Non-goals:
- Ignores collector, MTTR derivation, weekly promotion staging, or Kibana indexing.
```

### Seed 4: `add-ignores-with-approvals`

```text
/opsx:propose add-ignores-with-approvals

Add an `ignores` collector capturing all ignored/suppressed Snyk Code and Snyk Open Source issues with full justification metadata and approval records (D10, P2-FR-2, P2-FR-10).

Prerequisites to fill in before applying:
- V-1 / V-2: Confirmed API source(s) for ignore reason, expiry, actor, timestamp, and Ignore Approval Workflow reviewer identity across Snyk Code and Snyk Open Source.

Scope:
- Implement `src/snyk/ignores_api.py` and `src/snyk/collectors/ignores.py` following the collector isolation, deadline, retry, and logging contracts.
- Capture raw API payloads as evidence of record plus normalized CSV/JSON (and per-target split/PDF if required by the confirmed format policy), retaining reason, expiry, ignored_by, ignored_at, approval_status, approved_by, and approved_at.
- Document any API limitations explicitly in the manifest (e.g., if approver identity is correlated from audit logs).
- Extend `scripts/fake_snyk_api.py` with fabricated ignore and approval routes, and add unit + end-to-end tests.

Non-goals:
- MTTR calculation, weekly promotion, or modifying Snyk ignore state (read-only only).
```

### Seed 5: `add-mttr-and-sla-reporting`

```text
/opsx:propose add-mttr-and-sla-reporting

Compute remediation metrics (MTTR) from captured full-state findings snapshots independently of SLAs, with an optional config-driven SLA threshold layer (D11, P2-FR-3, P2-FR-9).

Prerequisites to fill in before applying:
- A7: Confirmed MTTR formula (default proposal: `FIRST_INTRODUCED` to `LAST_RESOLVED` per resolved finding, plus open-age distribution) and reopen handling.

Scope:
- Add deterministic MTTR derivation over the stored Group Export CSV (so metrics are reproducible from evidence of record without extra Snyk API calls).
- Emit per-finding interval records and aggregate summaries by severity, product, Org, and target (CSV + JSON, marked `derived: true` with `source_sha256` pointing to the source Export CSV).
- Add optional `SLA_THRESHOLDS` configuration (by severity: critical, high, medium, low) in YAML/env that annotates SLA compliance as a separate layer without altering raw MTTR numbers.
- Unit and integration tests covering UTC timestamp parsing, missing/open timestamps, severity grouping, and optional SLA overlays.

Non-goals:
- Modifying source Export CSVs, alerting on SLA breaches, or Kibana dashboarding.
```

### Seed 6: `add-weekly-promotion-and-alerting`

```text
/opsx:propose add-weekly-promotion-and-alerting

Add daily-pull fault-tolerant weekly snapshot promotion, Azure Monitor observability, and auditor handoff documentation (P1-FR-3, P1-FR-3a, P1-FR-8, P2-FR-7, NFR-4, D8).

Scope:
- Implement weekly snapshot state tracking in the non-WORM working store: daily runs check whether the current ISO week already has a `complete` WORM snapshot; if so, exit 0 as a logged no-op; if not, run capture and promote to WORM on completion (retaining late-by-1-to-2-days tolerance and ensuring no week is missed).
- Emit a single terminal `run_summary` structured JSON log line on `audit_keeper` (matching Ecolab's Azure Monitor pattern: `run_id`, `outcome`, `duration_seconds`, `week_id`, `promoted`, per-collector status, error summary) on both success and failure.
- Add an Azure Monitor / Action Groups alerting runbook with sample Kusto queries for failed runs, latency thresholds, and missed weekly snapshots (application code does not ship IaC alert rules).
- Author the auditor-facing evidence guide (storage layout, sampling workflow, manifest & `verify-manifest` walkthrough, completeness proof) and troubleshooting/error-code runbook.
- Unit and integration tests for weekly idempotency, retry-next-day promotion after an incomplete run, and `run_summary` log emission.

Non-goals:
- Azure IaC provisioning for Action Groups or Alert Rules, Kibana/Elasticsearch ingest, or Phase 3 products.
```

---

## 7. How to Maintain This Document

Update this file whenever any of the following occur:

1. **After live verification (`V-1`..`V-8`):** Move the row in Section 4 to **Verified**, record the UTC date and factual observation, and tighten the matching Seed Prompt in Section 6.
2. **After client answers or Confluence updates:** Re-sync Section 1 (page versions/dates), Section 3 (requirement statuses), and Section 4 (client confirmations).
3. **After archiving an OpenSpec change (`/opsx:archive`):** Update Section 1 (repo baseline + archived change), mark satisfied rows **Implemented** in Section 3 with file/line citations, and remove or check off the completed item in Section 5–6.
4. **Before delivery / handover:** Keep this file free of tokens, customer finding rows, commercial/pricing/hours figures, and other-customer references so it can stay safely in the repository.
