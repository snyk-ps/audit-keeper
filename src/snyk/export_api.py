"""Export API calls: start, poll status, result, and file download."""

from __future__ import annotations

from collections.abc import Iterator
from typing import Any

from snyk.client import SnykClient
from snyk.errors import ResultShapeError

EXPORT_TYPE = "resource"
_URL_KEYS = ("url", "file_url", "download_url", "href", "link")


def build_filters(
    *,
    product: str,
    introduced_from: str,
    origins: list[str],
    statuses: list[str],
    org_ids: list[str],
) -> dict[str, Any]:
    """Build the Export ``filters`` object for one product.

    Args:
        product: One ``product_name`` value.
        introduced_from: Date or date-time. A date is sent as midnight UTC.
        origins: ``project_origin`` values. Omitted when empty.
        statuses: ``issue_status`` values. Omitted when empty.
        org_ids: ``orgs`` values. Omitted when empty.

    Returns:
        The filters object.
    """
    introduced = introduced_from if "T" in introduced_from else f"{introduced_from}T00:00:00Z"
    filters: dict[str, Any] = {
        "product_name": [product],
        "introduced": {"from": introduced},
    }
    if origins:
        filters["project_origin"] = list(origins)
    if statuses:
        filters["issue_status"] = list(statuses)
    if org_ids:
        filters["orgs"] = list(org_ids)
    return filters


def start_export(client: SnykClient, group_id: str, filters: dict[str, Any]) -> str:
    """Start one Group issues export.

    Args:
        client: Snyk client.
        group_id: Group id.
        filters: Filters from :func:`build_filters`.

    Returns:
        The export id.
    """
    body = {
        "data": {
            "type": EXPORT_TYPE,
            "attributes": {"dataset": "issues", "formats": ["csv"], "filters": filters},
        }
    }
    response = client.request("POST", f"/groups/{group_id}/export", json_body=body)
    return str(response.json()["data"]["id"])


def export_status(client: SnykClient, group_id: str, export_id: str) -> str:
    """Return the status of an export job.

    A ``303`` response with an empty body indicates the job has finished
    without following the redirect or parsing a JSON payload.

    Args:
        client: Snyk client.
        group_id: Group id.
        export_id: Export id.

    Returns:
        The job status string.

    Raises:
        ResultShapeError: A non-303 poll response did not contain valid JSON
            with a ``data.attributes.status`` string.
    """
    response = client.request("GET", f"/groups/{group_id}/jobs/export/{export_id}")
    if response.status_code == 303:
        return "FINISHED"
    try:
        payload = response.json()
    except ValueError as exc:
        raise ResultShapeError("export job status response was not valid JSON") from exc
    if not isinstance(payload, dict):
        raise ResultShapeError("export job status response was not a JSON object")
    data = payload.get("data")
    attributes = data.get("attributes") if isinstance(data, dict) else None
    status = attributes.get("status") if isinstance(attributes, dict) else None
    if not isinstance(status, str) or not status:
        raise ResultShapeError("export job status response lacked data.attributes.status")
    return status


def export_result(client: SnykClient, group_id: str, export_id: str) -> dict[str, Any]:
    """Return the result attributes of a finished export.

    Args:
        client: Snyk client.
        group_id: Group id.
        export_id: Export id.

    Returns:
        The ``data.attributes`` object, including ``row_count`` and ``results``.
    """
    response = client.request("GET", f"/groups/{group_id}/export/{export_id}")
    attributes = response.json()["data"]["attributes"]
    if not isinstance(attributes, dict):
        raise ResultShapeError("export result attributes were not an object")
    return attributes


def result_urls(attributes: dict[str, Any]) -> list[str]:
    """Extract file URLs from an untyped ``results`` array.

    Args:
        attributes: Export result attributes.

    Returns:
        One URL per result entry.

    Raises:
        ResultShapeError: An entry has none of the recognised URL keys. The
            message lists the keys and not the values.
    """
    urls: list[str] = []
    for entry in attributes.get("results") or []:
        if not isinstance(entry, dict):
            raise ResultShapeError("export result entry was not an object")
        found = next((str(entry[key]) for key in _URL_KEYS if entry.get(key)), None)
        if found is None:
            keys = ", ".join(sorted(str(key) for key in entry))
            raise ResultShapeError(f"export result entry has no file URL (keys: {keys})")
        urls.append(found)
    if not urls:
        raise ResultShapeError("export result contained no files")
    return urls


def download(client: SnykClient, url: str) -> Iterator[bytes]:
    """Download one export file without sending the API token.

    Args:
        client: Snyk client.
        url: File URL from :func:`result_urls`.

    Returns:
        A chunk iterator.
    """
    return client.iter_download(url)
