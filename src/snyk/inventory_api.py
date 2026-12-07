"""Inventory calls: Orgs in a Group, and projects and targets in an Org."""

from __future__ import annotations

from typing import Any

from snyk.client import SnykClient


def list_orgs(client: SnykClient, group_id: str) -> list[dict[str, Any]]:
    """List every Org in a Group.

    Args:
        client: Snyk client.
        group_id: Group id.

    Returns:
        JSON:API resource objects.
    """
    return _collect(client, f"/groups/{group_id}/orgs", {})


def list_projects(
    client: SnykClient,
    org_id: str,
    origins: list[str],
) -> list[dict[str, Any]]:
    """List projects in an Org.

    ``expand=target`` is sent because the published projects reference has an
    expand parameter. ``origins`` is sent when configured, and the result is
    also filtered locally in case the server ignores the parameter.

    Args:
        client: Snyk client.
        org_id: Org id.
        origins: Origin allow list. Empty means no filter.

    Returns:
        JSON:API project objects.
    """
    params: dict[str, Any] = {"expand": "target"}
    if origins:
        params["origins"] = origins
    items = _collect(client, f"/orgs/{org_id}/projects", params)
    if not origins:
        return items
    allowed = set(origins)
    return [item for item in items if _attribute(item, "origin") in allowed]


def list_targets(client: SnykClient, org_id: str) -> list[dict[str, Any]]:
    """List targets in an Org.

    Args:
        client: Snyk client.
        org_id: Org id.

    Returns:
        JSON:API target objects.
    """
    return _collect(client, f"/orgs/{org_id}/targets", {})


def _collect(client: SnykClient, path: str, params: dict[str, Any]) -> list[dict[str, Any]]:
    items: list[dict[str, Any]] = []
    for response in client.paginate(path, params):
        data = response.json().get("data") or []
        items.extend(item for item in data if isinstance(item, dict))
    return items


def _attribute(item: dict[str, Any], name: str) -> Any:
    attributes = item.get("attributes")
    if isinstance(attributes, dict):
        return attributes.get(name)
    return None
