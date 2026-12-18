## Why

The repository names a specific client in its package description, README, OpenSpec project context, and several archived change records. Those references tie a generic tool to one client and are not needed for the tool to work. The `docs/` directory holds client-specific planning material that is out of scope for this repository.

## What Changes

- Delete the `docs/` directory (`docs/PHASE1_TODO.md`, `docs/GAP_AND_OPENSPEC_ROADMAP.md`).
- Remove the `docs/_build/` entry from `.gitignore`, since the directory it ignores no longer exists.
- Replace every client-name reference with "the customer" (or a possessive form such as "the customer's") in:
  - `pyproject.toml` (project description)
  - `README.md` (description)
  - `openspec/config.yaml` (project context)
  - archived changes `2026-12-18-add-azure-blob-client` (proposal), `2026-12-11-add-snyk-csv-exporter` (proposal and design)
- Reword two archived `design.md` lines that link to the deleted `docs/` files so they no longer point at missing files. Meaning is preserved.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

None. No requirement in `openspec/specs/` changes. This change does not add, modify, or remove any capability, and no capability spec mentions this cleanup.

## Impact

- Documentation and metadata text only. No runtime code, CLI behavior, configuration keys, or tests change.
- `pyproject.toml` changes only the `description` string.
- Archived change records are edited for wording only. Their requirements, tasks, and decisions are unchanged.

## Non-goals

- No change to any requirement, scenario, or behavior in `openspec/specs/`.
- No new documentation to replace `docs/`.
- No rewrite of archived change history beyond the listed wording replacements.
- No change to `data/` files beyond what is listed above.
