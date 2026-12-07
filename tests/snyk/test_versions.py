"""Tests for API version selection."""

from snyk.versions import DEFAULT_VERSIONS, version_for_path


def test_known_paths_use_their_pinned_version() -> None:
    """Each endpoint keeps its own version."""
    assert version_for_path("/groups/g/export", DEFAULT_VERSIONS) == "2024-10-15"
    assert version_for_path("/groups/g/audit_logs/search", DEFAULT_VERSIONS) == "2024-04-29"
    assert version_for_path("/groups/g/orgs", DEFAULT_VERSIONS) == "2026-03-25"
    assert version_for_path("/orgs/o/projects", DEFAULT_VERSIONS) == "2026-03-25"
    assert version_for_path("/orgs/o/targets", DEFAULT_VERSIONS) == "2026-03-25"
    assert version_for_path("/self", DEFAULT_VERSIONS) == "2026-03-25"


def test_override_replaces_one_version() -> None:
    """A settings override changes only that endpoint."""
    versions = dict(DEFAULT_VERSIONS)
    versions["audit_logs"] = "2025-01-01"
    assert version_for_path("/groups/g/audit_logs/search", versions) == "2025-01-01"
