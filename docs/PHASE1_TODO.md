# Phase 1 (MVP) Completion: Gap Summary & Prioritized TODO

Living execution checklist for reaching **Phase 1 (MVP) completion** for Ecolab SOC 2 Type II compliance reporting. Companion to [`docs/GAP_AND_OPENSPEC_ROADMAP.md`](GAP_AND_OPENSPEC_ROADMAP.md).

- **Last updated (UTC):** `2026-12-11`
- **Repository baseline:** `main` @ `3890d34` (`uv run pytest`: 91 passed; Snyk Code clean on `src/` & `scripts/`; Snyk Open Source clean with `.snyk` ignore on `httpx 0.28.1` expiring `2027-03-07`)
- **OpenSpec status:** `add-snyk-csv-exporter` archived (`openspec/changes/archive/2026-12-11-add-snyk-csv-exporter/`). Its live findings are in `docs/GAP_AND_OPENSPEC_ROADMAP.md`. `fix-export-poll-303-and-audit-items` is also archived with this update.

---

## 1. Phase 1 Definition & Exit Criteria

Per the post-2026-12-01 scope, Phase 1 delivers an automated **Azure Container Apps (ACA) Job** running in Ecolab's tenant that captures **Snyk Code** and **Snyk Open Source** full-state findings (`Open`, `Resolved`, `Ignored`) for configured SCM origins (**Azure Repos**, **GitHub / GitHub Enterprise**, **BitBucket**; excluding CLI and pipeline-run scans) across the whole Group, and writes them to **WORM Azure Blob Storage** with integrity manifests.

**Phase 1 Exit Criteria (all required):**
1. **Two consecutive weekly runs** succeed end-to-end in Ecolab's Azure tenant (ACA Job → WORM Blob using Managed Identity + Key Vault).
2. **Sampled per-target CSVs and the Group master CSV** reconcile to Snyk UI/API counts.
3. **Derived JSON and PDF renditions** reconcile to their source Export CSV and pass `verify-manifest` (including `source_sha256` lineage).

*(Out of Phase 1, tracked in Phase 2: separate audit-log job, ignores with approval records, MTTR/SLA reporting, and full auditor guide. Note that starting interim audit-log capture remains urgent in parallel due to Snyk's ~90-day retention window.)*

---

## 2. Current Gap to Phase 1 Completion

`Audit_Keeper` already implements the **local Group-CSV core** (config precedence, SNYK-US-02 defaults, Export API collector with budget guard & row-count check, inventory collector, manifest & local `verify-manifest`, fake API, non-root `Dockerfile`, and 91 passing tests).

Six gaps separate the current codebase from Phase 1 completion:

1. **Live API verification not yet closed (`V-3`, `V-4`, `V-5`, `V-6`, `V-7`):** The `issues` collector has not run against a live Snyk Group yet. Exact Export `results[]` key, full-state (`Resolved`/`Ignored`) return behavior, native JSON availability, exact SCM `project_origin` strings (including GitHub Enterprise & BitBucket), and the target join key (`ASSET_ID` vs inventory) are still unverified.
2. **No Azure storage or durable working state (`P1-FR-6`, `NFR-1`, `NFR-2`, `NFR-8`):** `AzureBlobSink` is a stub (`src/integrations/azure_sink.py`), `StateStore` (`src/common/state.py`) is local filesystem only (lost on ephemeral ACA runs), and `verify-manifest` only reads local disk.
3. **No per-target partitioning or JSON/PDF renditions (`P1-FR-4`, `P1-FR-5`, `P2-FR-8`):** Currently only Group CSV + optional `--split-by-org` exist. Phase 1 requires `{product}/{org}/{target}/YYYY/MM/DD/{run_id}/` per repository, separate for Code and Open Source, in **CSV, JSON, and PDF**, with `source_path`/`source_sha256` lineage in `manifest.json` (`src/common/manifest.py:13`).
4. **No daily-pull → weekly WORM promotion (`P1-FR-3`, `P1-FR-3a`):** The CLI is single-run only; it does not track weekly completion in working state, retry on failure, or no-op once the current ISO week has a complete snapshot.
5. **Observability & alerting incomplete (`P1-FR-8`):** Per-HTTP-call JSON logs exist (`src/snyk/client.py:271`), but there is no terminal `run_summary` JSON log line and no Azure Monitor / Action Groups Kusto alerting runbook.
6. **Deployment, container distribution, & client prerequisites (`NFR-3`, `NFR-5`, `NFR-7`, `E-new`):** ACA Job deployment templates/docs (Key Vault, Managed Identity RBAC, ACR image pull), Snyk image publishing route (`I-8`), local Zscaler CA guidance, and a handful of Ecolab confirmations (sandbox/deactivated projects, WORM locked vs unlocked, empty-repo files, PDF layout) are still open.

---

## 3. Prioritized Phase 1 TODO

Items are ordered by dependency and risk reduction. Every code change follows OpenSpec (`/opsx:propose` → review → `/opsx:apply` → `/opsx:archive`).

### Priority 1 — Close Live Verification & Archive Baseline (Unblocks all Phase 1 specs)

- [ ] **P1-1. Run live `issues` verification on a test Group (`V-3`, `V-4`, `V-7`)** *(partly done `2026-12-14` on Aperture Science: `V-7` verified against inventory run `20261214T164736Z-d80286`, `V-3` and `V-4` partial; Azure Repos, GitHub Enterprise, BitBucket origins and `Ignored` rows still need a Group that has them)*
  - Run `export --collectors issues,inventory` against an Enterprise test Group (or Ecolab once token is available).
  - Confirm: Export `results[]` URL field name; whether `introduced.from=2015-01-01` with empty `SNYK_ISSUE_STATUSES` returns `Open`, `Resolved`, and `Ignored` rows; whether Export supports native JSON (`formats: ["json"]`); exact `project_origin` strings for Azure Repos, GitHub / GitHub Enterprise, BitBucket, and CLI/pipeline scans; and whether `ASSET_ID` maps cleanly to Snyk targets.
  - Record findings in `openspec/changes/add-snyk-csv-exporter/design.md` ("Live verification findings") and close `tasks.md` `14.1`–`14.2`.
- [x] **P1-2. Archive `add-snyk-csv-exporter` (`tasks.md` `15.1`)** *(archived `2026-12-11` with `14.1`–`14.2` still unchecked; live findings are recorded in `GAP_AND_OPENSPEC_ROADMAP.md`)*
  - Run `openspec archive add-snyk-csv-exporter` so canonical specs exist in `openspec/specs/` before proposing Phase 1 follow-up changes.
- [ ] **P1-3. Obtain blocking Phase 1 confirmations from Ecolab (`E-new`)**
  - Confirm: (a) sandbox & deactivated projects (`B6`), (b) WORM locked vs unlocked & storage provisioning owner (`E1`), (c) non-WORM working store choice (Azure Table Storage vs non-WORM Blob container), (d) empty-repo / zero-finding file behavior (`C3`), (e) per-target PDF layout (detail table vs summary + table, `D5`), (f) image acceptance rules (`E4`), and (g) alert destination (`E6`).

### Priority 2 — Azure Vault Delivery & Durable Working State (`add-azure-blob-sink-and-state`)

- [ ] **P1-4. Propose and implement `AzureBlobSink` (`P1-FR-6`, `NFR-1`, `NFR-2`)**
  - Implement `src/integrations/azure_sink.py` using `DefaultAzureCredential` (Managed Identity), streaming sha256/byte calculation, `If-None-Match: *` no-overwrite enforcement, `run_id`/`sha256` blob metadata, and manifest-last commit.
  - Add Azure SDK packages under `[project.optional-dependencies] azure` in `pyproject.toml` and pass Snyk Open Source & Snyk Code scans.
- [ ] **P1-5. Implement durable non-WORM working state (`NFR-8`)**
  - Add a `StateBackend` abstraction to `src/common/state.py` with local JSON for dev/test and an Azure non-WORM backend (Azure Table Storage or non-WORM Blob with ETag concurrency control) for the rolling-hour Export POST budget and weekly promotion state.
- [ ] **P1-6. Extend `verify-manifest` for Azure Blob (`P1-FR-7`, `D7`)**
  - Allow `verify-manifest` to read manifests and verify blob hashes directly against Azure Blob Storage without requiring `SNYK_TOKEN`.
- [ ] **P1-7. Document local Zscaler CA handling (`NFR-7`)**
  - Document `SSL_CERT_FILE` / custom CA bundle configuration in `CONFIGURATION.md` for local developer runs behind Zscaler.

### Priority 3 — Per-Target Partitioning & Multi-Format Renditions (`add-per-target-multi-format-export`)

- [ ] **P1-8. Implement per-target path layout & split (`P1-FR-5`, `P1-FR-13`)**
  - Partition Group Export CSVs by Snyk target under `{product}/{org_slug}/{target_slug}/YYYY/MM/DD/{run_id}/` for both `code` and `open-source`, while retaining the unmodified Group master CSV as evidence of record.
  - Reconcile per-target outputs against `inventory/targets.csv` (and handle zero-finding targets per `C3` confirmation).
  - Update default/example `SNYK_PROJECT_ORIGINS` with verified Azure Repos, GitHub / GitHub Enterprise, and BitBucket origin strings (`V-4`).
- [ ] **P1-9. Add JSON and PDF renditions per target (`P1-FR-4`, `P2-FR-8`, `D12`, `D13`)**
  - Emit JSON per target (native Export JSON if `V-3` confirms it, otherwise derived from stored CSV).
  - Render PDF per target from the stored CSV using a Snyk-clean Python library, sized and tested against ACA Job execution limits (`V-6`) for thousands of targets × 2 products (or staged across executions if needed).
- [ ] **P1-10. Add derived-file lineage to manifest & `verify-manifest` (`P1-FR-7`, `D5`, `D7`)**
  - Extend `FileEntry` (`src/common/manifest.py`) with `source_path` and `source_sha256` on every `derived: true` entry (per-target CSV, JSON, PDF) and verify both file hashes and source pointers in `verify-manifest`.

### Priority 4 — Weekly Promotion, Observability & ACA Deployment (`add-weekly-promotion-and-alerting`)

- [ ] **P1-11. Implement daily-pull → weekly WORM promotion (`P1-FR-3`, `P1-FR-3a`)**
  - Track weekly snapshot status in the non-WORM working store: daily runs check whether the current ISO week already has a `complete` WORM snapshot; no-op cleanly if complete, otherwise run and promote on completion (handling 1–2 day late retries so no week is missed).
- [ ] **P1-12. Add terminal `run_summary` log & Azure Monitor alerting runbook (`P1-FR-8`)**
  - Emit one terminal `run_summary` structured JSON log line (`run_id`, `outcome`, `duration_seconds`, `week_id`, `promoted`, per-collector status, error summary) on every run.
  - Provide an Azure Monitor + Action Groups alerting runbook with sample Kusto queries for failed runs, latency thresholds, and missed weekly snapshots (following Ecolab's established Azure Monitor pattern).
- [ ] **P1-13. Finalize ACA Job deployment guide & container image publication (`NFR-3`, `NFR-5`, `D8`, `I-8`)**
  - Publish ACA Job deployment manifests/docs covering: Key Vault secret reference for `SNYK_TOKEN`, Managed Identity RBAC roles on WORM vault and non-WORM working store, ACR pull from Snyk's published image, and troubleshooting/error-code reference.

### Priority 5 — Pre-Delivery Security, Scale, & Exit-Criteria Sign-Off

- [ ] **P1-14. Security hygiene check (`V-8`)**
  - Revisit the `.snyk` ignore for `SNYK-PYTHON-HTTPX-23352778` (`httpx 0.28.1`, expires `2027-03-07`) — upgrade if a fixed release has shipped, or implement the `Content-Encoding` header guard in `src/snyk/client.py`.
  - Run Snyk Open Source on final `uv.lock` and Snyk Code on `src/` and `scripts/` in the approved delivery org; resolve any high/critical findings.
- [ ] **P1-15. Scale test & Phase 1 exit validation in Ecolab's tenant (`V-5`, `V-6`)**
  - Run two consecutive weekly ACA Job executions against Ecolab's SNYK-US-02 Group (350+ Orgs, 14K+ projects).
  - Verify execution time fits within ACA Job limits, reconcile sampled per-target CSV/JSON/PDF files against Snyk UI/API counts, and confirm `verify-manifest` passes on both runs.

---

## 4. Ordered Execution Workflow (Manual vs. Automated)

Strictly ordered sequence from `main` @ `3890d34` to Phase 1 completion. Each step's prerequisites are satisfied by earlier steps, preserving OpenSpec's mandatory human review/approval gates.

> **Lead-time tip:** Send Ecolab the `E-new` confirmations alongside **W-01** so answers are in hand before **W-08**.

| ID | Track / Change | Step Description | Mode | Prerequisites | Next Step |
| --- | --- | --- | --- | --- | --- |
| **W-01** | Baseline verify | Place an Enterprise test Group token (`SNYK_TOKEN`, `SNYK_GROUP_ID`, `SNYK_API_BASE`) in local `.env` *(and send Ecolab the `E-new` confirmation list in parallel)*. | **Manual** | Current `main` (`3890d34`) | `W-02` |
| **W-02** | Baseline verify | Run live `check-config` and `export --collectors issues,inventory` against the test Group; capture `V-3` (Export `results[]` URL key, full-state coverage, native JSON), `V-4` (`project_origin` strings), and `V-7` (`ASSET_ID` / target join); record findings in `design.md` and `docs/GAP_AND_OPENSPEC_ROADMAP.md`; close `tasks.md` `14.1`–`14.2`. | **Automated (AI)** | `W-01` | `W-03` |
| **W-03** | Baseline archive | Review live verification findings and approve archiving `add-snyk-csv-exporter`. | **Manual** | `W-02` | `W-04` |
| **W-04** | Baseline archive | Run `openspec archive add-snyk-csv-exporter` (`tasks.md` `15.1`) to populate canonical `openspec/specs/` and update `docs/PHASE1_TODO.md`. | **Automated (AI)** | `W-03` | `W-05` |
| **W-05** | `add-azure-blob-sink-and-state` | Run `/opsx:propose add-azure-blob-sink-and-state` (Seed 1: `AzureBlobSink` with `DefaultAzureCredential` + `If-None-Match: *`, non-WORM `StateBackend`, Azure `verify-manifest`, local Zscaler CA docs). | **Automated (AI)** | `W-04` | `W-06` |
| **W-06** | `add-azure-blob-sink-and-state` | Review and approve the `add-azure-blob-sink-and-state` proposal (confirming Azure Table Storage vs non-WORM Blob for working state). | **Manual** | `W-05` | `W-07` |
| **W-07** | `add-azure-blob-sink-and-state` | Run `/opsx:apply add-azure-blob-sink-and-state` (implement sink, state backend, Azure `verify-manifest`, Zscaler docs, unit tests, and Snyk Open Source + Snyk Code scans on new Azure SDK deps). | **Automated (AI)** | `W-06` | `W-08` |
| **W-08** | `add-azure-blob-sink-and-state` | Review PR/implementation, approve archive of `add-azure-blob-sink-and-state`, and supply Ecolab's `E-new` design confirmations (sandbox/deactivated projects, empty-repo files `C3`, PDF layout `D5`, folder/slug rules `C4`/`C5`). | **Manual** | `W-07` | `W-09` |
| **W-09** | `add-per-target-multi-format-export` | Archive `add-azure-blob-sink-and-state` and run `/opsx:propose add-per-target-multi-format-export` (Seed 3: `{product}/{org}/{target}/YYYY/MM/DD/{run_id}/` split, JSON + PDF renditions, `source_path`/`source_sha256` manifest lineage, verified `SNYK_PROJECT_ORIGINS` defaults). | **Automated (AI)** | `W-08` *(and `V-3`/`V-4`/`V-7` from `W-02`)* | `W-10` |
| **W-10** | `add-per-target-multi-format-export` | Review and approve the `add-per-target-multi-format-export` proposal (confirming PDF library, layout, and ACA timeout/staging strategy `V-6`). | **Manual** | `W-09` | `W-11` |
| **W-11** | `add-per-target-multi-format-export` | Run `/opsx:apply add-per-target-multi-format-export` (implement per-target split, inventory reconciliation, JSON & PDF renderers, manifest lineage, `verify-manifest` updates, tests, Snyk scans). | **Automated (AI)** | `W-10` | `W-12` |
| **W-12** | `add-per-target-multi-format-export` | Review PR/implementation, approve archive of `add-per-target-multi-format-export`, and confirm Ecolab alert destination (`E6`) and image publication route (`I-8`). | **Manual** | `W-11` | `W-13` |
| **W-13** | `add-weekly-promotion-and-alerting` | Archive `add-per-target-multi-format-export` and run `/opsx:propose add-weekly-promotion-and-alerting` (Seed 6: daily-pull → weekly WORM promotion, terminal `run_summary` JSON log, Azure Monitor Kusto alerting runbook, ACA Job / Key Vault / ACR deployment docs). | **Automated (AI)** | `W-12` | `W-14` |
| **W-14** | `add-weekly-promotion-and-alerting` | Review and approve the `add-weekly-promotion-and-alerting` proposal. | **Manual** | `W-13` | `W-15` |
| **W-15** | `add-weekly-promotion-and-alerting` | Run `/opsx:apply add-weekly-promotion-and-alerting` (implement weekly promotion state, `run_summary` log, Kusto runbook, ACA Job deployment templates/docs, tests, Snyk scans). | **Automated (AI)** | `W-14` | `W-16` |
| **W-16** | Pre-delivery gate | Review PR/implementation, approve archive of `add-weekly-promotion-and-alerting`, and confirm the delivery Snyk org for final security scans. | **Manual** | `W-15` | `W-17` |
| **W-17** | Pre-delivery gate | Archive `add-weekly-promotion-and-alerting`; complete security hygiene (`V-8`: revisit `.snyk` `httpx` ignore or add `Content-Encoding` guard, run full `uv run pytest`, Snyk Open Source on `uv.lock`, and Snyk Code on `src/` & `scripts/` in delivery org); update `docs/PHASE1_TODO.md` and `docs/GAP_AND_OPENSPEC_ROADMAP.md`. | **Automated (AI)** | `W-16` | `W-18` |
| **W-18** | Tenant deployment | Tag and publish release image (`v*.*.*`); pull into Ecolab's ACR; provision/verify Ecolab Azure resources (WORM Blob container with 3-year retention, non-WORM working store, Key Vault `SNYK_TOKEN`, Managed Identity RBAC, ACA Job schedule, Azure Monitor alerts). | **Manual** | `W-17` | `W-19` |
| **W-19** | Exit validation | Run **two consecutive weekly ACA Job executions** in Ecolab's SNYK-US-02 tenant (`V-5`/`V-6` scale check), reconcile sampled per-target CSV/JSON/PDF files against Snyk UI/API counts, and run `verify-manifest` on both runs. | **Manual** | `W-18` | `W-20` |
| **W-20** | Sign-off | Record Phase 1 exit sign-off and update `docs/PHASE1_TODO.md` and Confluence status. | **Manual** | `W-19` | `DONE (Phase 1)` |

---

## 5. Suggested Immediate Next Actions

1. **Run `P1-1`** (live `issues` + `inventory` run on an Enterprise test Group) to close `V-3`, `V-4`, and `V-7` and unlock archiving `add-snyk-csv-exporter`.
2. **Kick off `P1-4`–`P1-6`** via `/opsx:propose add-azure-blob-sink-and-state` using Seed 1 in [`docs/GAP_AND_OPENSPEC_ROADMAP.md`](GAP_AND_OPENSPEC_ROADMAP.md#seed-1-add-azure-blob-sink-and-state) — it has zero API blockers.
3. **Send `P1-3`** confirmations to Ecolab in parallel so `add-per-target-multi-format-export` (`P1-8`–`P1-10`) can be proposed with locked answers.
