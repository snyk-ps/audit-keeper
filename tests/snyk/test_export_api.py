"""Tests for Export request filters."""

from snyk.export_api import build_filters


def test_optional_filters_are_omitted_when_empty() -> None:
    """Empty origin, status and Org lists are not sent."""
    filters = build_filters(
        product="Snyk Code",
        introduced_from="2015-01-01",
        origins=[],
        statuses=[],
        org_ids=[],
    )
    assert filters == {
        "product_name": ["Snyk Code"],
        "introduced": {"from": "2015-01-01T00:00:00Z"},
    }


def test_optional_filters_are_included_when_set() -> None:
    """Configured origins and Orgs are copied into the filters."""
    filters = build_filters(
        product="Snyk Open Source",
        introduced_from="2015-01-01T00:00:00Z",
        origins=["github", "azure-repos"],
        statuses=["Open"],
        org_ids=["o1", "o2"],
    )
    assert filters["project_origin"] == ["github", "azure-repos"]
    assert filters["orgs"] == ["o1", "o2"]
    assert filters["issue_status"] == ["Open"]
