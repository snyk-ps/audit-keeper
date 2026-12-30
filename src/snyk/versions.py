"""Pinned Snyk REST API versions.

Export and audit logs are pinned to the GA dates this change was specified
against. Orgs, projects, targets and self use the version the current
docs.snyk.io reference examples show. Each value can be overridden.
"""

from __future__ import annotations

from typing import Mapping

DEFAULT_VERSIONS = {
    "export": "2024-10-15",
    "audit_logs": "2024-04-29",
    "orgs": "2026-03-25",
    "projects": "2026-03-25",
    "targets": "2026-03-25",
    "self": "2026-03-25",
    "policies": "2024-10-15",
}


def versions_from_settings(settings: object) -> dict[str, str]:
    """Read version overrides from a settings object.

    Args:
        settings: Any object with the ``snyk_api_version_*`` attributes.

    Returns:
        Endpoint name to version string.
    """
    return {
        name: str(getattr(settings, f"snyk_api_version_{name}"))
        for name in DEFAULT_VERSIONS
    }


def version_for_path(path: str, versions: Mapping[str, str]) -> str:
    """Choose the version query value for a REST path.

    Args:
        path: Path beginning at the resource, without the ``/rest`` prefix.
        versions: Overrides, usually from :func:`versions_from_settings`.

    Returns:
        The version date for that endpoint.
    """
    if path.rstrip("/").endswith("/self"):
        return versions["self"]
    if "/audit_logs" in path:
        return versions["audit_logs"]
    if "/jobs/export" in path or "/export" in path:
        return versions["export"]
    if "/targets" in path:
        return versions["targets"]
    if "/projects" in path:
        return versions["projects"]
    if "/policies" in path:
        return versions["policies"]
    if path.rstrip("/").endswith("/orgs"):
        return versions["orgs"]
    return versions["export"]
