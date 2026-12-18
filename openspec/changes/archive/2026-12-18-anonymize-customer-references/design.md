## Context

Client-specific wording appears in active files (`pyproject.toml`, `README.md`, `openspec/config.yaml`) and in three archived OpenSpec change files. `docs/` holds two client-specific planning documents. Two archived `design.md` files link to one of those documents. Deleting `docs/` would leave those links pointing at nothing.

Archived changes are normally immutable history. This change edits them for wording only, as the user explicitly requested. Requirements, tasks, and decisions in those files stay the same.

## Goals / Non-Goals

**Goals**
- No client name remains anywhere in the workspace, including hidden files and archived changes.
- No link or path in the repository points at a deleted `docs/` file.

**Non-Goals**
- No capability, requirement, or scenario change.
- No runtime or test change.
- No edits to `data/.env` or other secret files. These are checked by hand only.

## Decisions

1. **Replacement wording.** Each client-name reference becomes "the customer", with a possessive "the customer's" or capitalized "The customer" at the start of a sentence. This is the single generic term the user specified.
2. **Dangling `docs/` links.** Each reference is reworded to keep its meaning without a path. Examples: "tracked in a roadmap document that has since been removed", or "tracked as open item `V-3`".
3. **`.gitignore`.** The `docs/_build/` entry is removed because it only covers the deleted directory.
4. **No `specs/` delta.** This change has no capability changes, so no delta files are created. Archive therefore has nothing to merge into `openspec/specs/`.

## Verification

- `rg -i --hidden --no-ignore "<client name>" . --glob '!.git/*'` returns no matches. Generated directories (`.venv`, `__pycache__`, `.pytest_cache`) are excluded or are not readable, and are noted in the verification output.
- `rg -n "docs/"` returns no matches.
- `test ! -e docs` succeeds.
- `uv run pytest` passes.
- `data/.env` is reviewed manually for the client name without printing its contents.
