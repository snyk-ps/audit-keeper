# inventory-export Specification

## Purpose
Orgs, projects, and targets snapshot with bounded concurrency and per-Org failure isolation.

## Requirements

### Requirement: Inventory snapshot of Orgs, projects and targets
The inventory collector SHALL list Orgs with `GET /rest/groups/{group_id}/orgs`, then for each in-scope Org list projects with `GET /rest/orgs/{org_id}/projects` and targets with `GET /rest/orgs/{org_id}/targets`, following pagination. When `SNYK_ORG_IDS` is set, only those Orgs SHALL be in scope. When `SNYK_PROJECT_ORIGINS` is set, projects SHALL be filtered to those origins (server-side if the API supports it, otherwise client-side). Projects with zero issues SHALL be included.

#### Scenario: All Orgs by default
- **WHEN** `SNYK_ORG_IDS` is empty and the Group has 3 Orgs
- **THEN** projects and targets are listed for all 3 Orgs

#### Scenario: Org allow list
- **WHEN** `SNYK_ORG_IDS` names 1 of the 3 Orgs
- **THEN** projects and targets are listed for that Org only, and `orgs.csv` still lists every Org with an in-scope flag

#### Scenario: Pagination across pages
- **WHEN** projects for one Org span two pages
- **THEN** all projects from both pages appear in `projects.csv`

### Requirement: Inventory CSV files
The collector SHALL write `orgs.csv`, `projects.csv` and `targets.csv` with one row per object and the columns documented in the design. Every file SHALL include the object's id and the parent ids needed to join it to the others. Values SHALL be taken from the API without transformation, except that nested values are written as compact JSON.

#### Scenario: Joinable files
- **WHEN** the inventory is written
- **THEN** every row in `projects.csv` has an `org_id` present in `orgs.csv`, and a `target_id` present in `targets.csv` when the API supplied one

#### Scenario: Zero-issue project included
- **WHEN** an Org has a project with no issues
- **THEN** that project appears in `projects.csv`

### Requirement: Bounded concurrency and per-Org failure isolation
The collector SHALL fetch Orgs concurrently with a configurable limit (default 5). A failure for one Org SHALL be recorded with the Org ID and error summary and SHALL NOT stop the others. Any per-Org failure SHALL mark the collector `failed` and the files SHALL still be written for the Orgs that succeeded.

#### Scenario: Concurrency limit respected
- **WHEN** 20 Orgs are fetched with a limit of 5
- **THEN** no more than 5 Org fetches are in progress at once

#### Scenario: One Org fails
- **WHEN** the projects call for one of 3 Orgs returns 500 after all retries
- **THEN** `projects.csv` and `targets.csv` are written for the other 2 Orgs, the manifest names the failing Org, and the collector is marked `failed`
