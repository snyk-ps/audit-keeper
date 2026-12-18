"""Tests for AzureBlobClient."""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest
from azure.core.exceptions import ResourceExistsError

from integrations.azure.client import AzureBlobClient


def test_client_validates_url_and_container() -> None:
    """Non-https URLs and empty containers are rejected."""
    with pytest.raises(ValueError, match="AZURE_STORAGE_ACCOUNT_URL"):
        AzureBlobClient("http://example.blob.core.windows.net", "vault")
    with pytest.raises(ValueError, match="AZURE_CONTAINER"):
        AzureBlobClient("https://example.blob.core.windows.net", "")


def test_client_uses_default_azure_credential() -> None:
    """DefaultAzureCredential is used when no credential is supplied."""
    with (
        patch("integrations.azure.client.DefaultAzureCredential") as mock_cred_cls,
        patch("integrations.azure.client.BlobServiceClient") as mock_service_cls,
    ):
        client = AzureBlobClient("https://example.blob.core.windows.net", "vault")
        mock_cred_cls.assert_called_once_with()
        mock_service_cls.assert_called_once_with(
            account_url="https://example.blob.core.windows.net",
            credential=mock_cred_cls.return_value,
        )
        mock_service_cls.return_value.get_container_client.assert_called_once_with("vault")
        assert client.account_url == "https://example.blob.core.windows.net"
        assert client.container == "vault"


def test_upload_blob_disables_overwrite_and_maps_collision() -> None:
    """upload_blob passes overwrite=False and maps ResourceExistsError to FileExistsError."""
    service = MagicMock()
    blob_client = service.get_container_client.return_value.get_blob_client.return_value
    client = AzureBlobClient(
        "https://example.blob.core.windows.net",
        "vault",
        service_client=service,
    )

    client.upload_blob("a/b.csv", b"data", metadata={"run_id": "r1"})
    blob_client.upload_blob.assert_called_once_with(
        b"data",
        overwrite=False,
        metadata={"run_id": "r1"},
    )

    blob_client.upload_blob.side_effect = ResourceExistsError("BlobAlreadyExists")
    with pytest.raises(FileExistsError, match="a/b.csv"):
        client.upload_blob("a/b.csv", b"data")


def test_set_metadata_and_exists() -> None:
    """set_metadata and exists delegate to the underlying blob client."""
    service = MagicMock()
    blob_client = service.get_container_client.return_value.get_blob_client.return_value
    blob_client.exists.return_value = True
    client = AzureBlobClient(
        "https://example.blob.core.windows.net",
        "vault",
        service_client=service,
    )

    client.set_metadata("a/b.csv", {"sha256": "abc"})
    blob_client.set_blob_metadata.assert_called_once_with(metadata={"sha256": "abc"})

    assert client.exists("a/b.csv") is True
    blob_client.exists.return_value = False
    assert client.exists("a/missing.csv") is False

    blob_client.download_blob.return_value.readall.return_value = b"hello"
    assert client.download_blob("a/b.csv") == b"hello"
