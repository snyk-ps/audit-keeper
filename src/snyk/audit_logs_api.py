"""Audit log search for a Group and for an Org."""

from __future__ import annotations

import httpx

from snyk.client import SnykClient


def search_group(
    client: SnykClient,
    group_id: str,
    start: str,
    end: str,
) -> list[httpx.Response]:
    """Search Group audit logs for a window.

    Args:
        client: Snyk client.
        group_id: Group id.
        start: Inclusive RFC3339 ``from``.
        end: Exclusive RFC3339 ``to``.

    Returns:
        Every page response, in order. Bodies are the raw evidence.
    """
    return _search(client, f"/groups/{group_id}/audit_logs/search", start, end)


def search_org(
    client: SnykClient,
    org_id: str,
    start: str,
    end: str,
) -> list[httpx.Response]:
    """Search one Org's audit logs for a window.

    Args:
        client: Snyk client.
        org_id: Org id.
        start: Inclusive RFC3339 ``from``.
        end: Exclusive RFC3339 ``to``.

    Returns:
        Every page response, in order.
    """
    return _search(client, f"/orgs/{org_id}/audit_logs/search", start, end)


def _search(client: SnykClient, path: str, start: str, end: str) -> list[httpx.Response]:
    params = {"from": start, "to": end, "size": 100, "sort_order": "ASC"}
    return list(client.paginate(path, params))
