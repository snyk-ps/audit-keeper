# Tasks: `anonymize-customer-references`

## 1. Delete `docs/`
- [x] Delete `docs/PHASE1_TODO.md` and `docs/GAP_AND_OPENSPEC_ROADMAP.md`, then remove the `docs/` directory.
- [x] Remove the `docs/_build/` line from `.gitignore`.

## 2. Active files
- [x] `pyproject.toml`: change the `description` to "Collect point-in-time Snyk application-security evidence for the customer's SOC 2 retention."
- [x] `README.md`: change "so <client> can retain it" to "so the customer can retain it".
- [x] `openspec/config.yaml`: change "for <client> SOC 2 Type II retention" to "for the customer's SOC 2 Type II retention".

## 3. Archived change records (wording only)
- [x] `openspec/changes/archive/2026-12-18-add-azure-blob-client/proposal.md`: change the client name to "the customer's" in the Why section.
- [x] `openspec/changes/archive/2026-12-11-add-snyk-csv-exporter/proposal.md`: change "<client> must show its" to "The customer must show its".
- [x] `openspec/changes/archive/2026-12-11-add-snyk-csv-exporter/design.md`: replace the three client-name references in the Context section with "The customer", "The customer tenant", and "The customer will operate".
- [x] `openspec/changes/archive/2026-12-11-add-snyk-csv-exporter/design.md`: reword the `docs/GAP_AND_OPENSPEC_ROADMAP.md` reference under `V-3` to "tracked as open item `V-3`".
- [x] `openspec/changes/archive/2026-12-14-fix-export-poll-303-and-audit-items/design.md`: reword the `docs/GAP_AND_OPENSPEC_ROADMAP.md` reference to "were tracked in a roadmap document that has since been removed".

## 4. Verification
- [x] Run `rg -i --hidden --no-ignore "<client name>" . --glob '!.git/**'` and confirm zero matches in readable files.
- [x] Run `rg -n "docs/"` and confirm no references to the deleted files remain outside this change's own artifacts.
- [x] Confirm `docs/` does not exist.
- [ ] Check `data/.env` by hand for the client name without printing its contents. The file was not readable in the sandbox.
- [x] Run `uv run pytest` and confirm all tests pass (110 passed).

## 5. Archive (human step only)
- [ ] Run `openspec archive anonymize-customer-references` only after the human reviewer approves the implementation. This change has no spec deltas, so nothing is merged into `openspec/specs/`. Do not mark this item done during implementation.
