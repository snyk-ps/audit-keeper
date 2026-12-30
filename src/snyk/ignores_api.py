"""Snyk V1 ignores and REST Org ignore policies API wrappers."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from snyk.client import SnykClient
from snyk.errors import SnykError


class ConsistentIgnoresDisabledError(SnykError):
    """Raised when an Org does not have Consistent Ignores enabled."""


def fetch_project_ignores(
    client: SnykClient,
    org_id: str,
    project_id: str,
) -> tuple[bytes, dict[str, Any]]:
    """Fetch all ignores for one Snyk Open Source project via V1.

    Args:
        client: Shared Snyk HTTP client.
        org_id: Snyk Org identifier.
        project_id: Snyk Project identifier.

    Returns:
        A ``(raw_bytes, parsed_dict)`` tuple.
    """
    response = client.request_v1("GET", f"/org/{org_id}/project/{project_id}/ignores")
    payload = response.json()
    return response.content, payload if isinstance(payload, dict) else {}


def iter_org_ignore_policies(
    client: SnykClient,
    org_id: str,
) -> Iterator[tuple[bytes, dict[str, Any]]]:
    """Yield raw and parsed pages of ignore policies for one Org via REST.

    Args:
        client: Shared Snyk HTTP client.
        org_id: Snyk Org identifier.

    Yields:
        ``(raw_bytes, parsed_dict)`` tuples for each page.

    Raises:
        ConsistentIgnoresDisabledError: The Org has Consistent Ignores disabled.
    """
    try:
        for page in client.paginate(
            f"/orgs/{org_id}/policies",
            {"limit": 100, "action_type": "ignore"},
        ):
            payload = page.json()
            yield page.content, payload if isinstance(payload, dict) else {}
    except SnykError as exc:
        if exc.status in (403, 404):
            raise ConsistentIgnoresDisabledError(
                f"Consistent Ignores unavailable for org {org_id} (HTTP {exc.status})",
                exc.status,
            ) from exc
        raise
