"""Tests for the Azure sink stub."""

import pytest

from integrations.azure_sink import AzureBlobSink


def test_valid_settings_are_not_implemented() -> None:
    """A valid account still refuses to run and names the follow-up change."""
    sink = AzureBlobSink("https://example.blob.core.windows.net", "vault")
    with pytest.raises(NotImplementedError, match="add-azure-blob-sink"):
        sink.ensure_available()


def test_invalid_url_is_rejected() -> None:
    """An http URL is rejected by name."""
    with pytest.raises(ValueError, match="AZURE_STORAGE_ACCOUNT_URL"):
        AzureBlobSink("http://example", "vault")
