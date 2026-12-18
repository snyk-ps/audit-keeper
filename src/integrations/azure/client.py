"""Azure Blob Storage client using DefaultAzureCredential."""

from __future__ import annotations

from typing import Any, BinaryIO

from azure.core.exceptions import ResourceExistsError
from azure.identity import DefaultAzureCredential
from azure.storage.blob import BlobServiceClient, ContainerClient


class AzureBlobClient:
    """Thin wrapper around ``azure-storage-blob`` with no-overwrite uploads.

    Authenticates using ``DefaultAzureCredential`` (Managed Identity on Azure
    Container Apps, ``az login`` locally). Does not require Key Vault, account
    keys, or SAS tokens.

    Args:
        account_url: Storage account URL. Must start with ``https://``.
        container: Target blob container name.
        credential: Optional credential override for testing. Defaults to
            ``DefaultAzureCredential()``.
        service_client: Optional ``BlobServiceClient`` override for testing.

    Raises:
        ValueError: ``account_url`` is not an ``https://`` URL or ``container``
            is empty.
    """

    def __init__(
        self,
        account_url: str,
        container: str,
        *,
        credential: Any | None = None,
        service_client: BlobServiceClient | None = None,
    ) -> None:
        if not account_url.startswith("https://"):
            raise ValueError("AZURE_STORAGE_ACCOUNT_URL must be an https URL")
        if not container:
            raise ValueError("AZURE_CONTAINER is missing")
        self.account_url = account_url
        self.container = container
        if service_client is not None:
            self._service_client = service_client
        else:
            cred = credential if credential is not None else DefaultAzureCredential()
            self._service_client = BlobServiceClient(account_url=account_url, credential=cred)
        self._container_client: ContainerClient = self._service_client.get_container_client(container)

    def upload_blob(
        self,
        blob_name: str,
        data: bytes | BinaryIO,
        *,
        metadata: dict[str, str] | None = None,
    ) -> None:
        """Upload ``data`` to ``blob_name`` without overwriting an existing blob.

        Args:
            blob_name: Relative blob path inside the container.
            data: Bytes or a readable binary stream.
            metadata: Optional non-secret blob metadata.

        Raises:
            FileExistsError: A blob already exists at ``blob_name``.
        """
        blob_client = self._container_client.get_blob_client(blob_name)
        try:
            blob_client.upload_blob(data, overwrite=False, metadata=metadata or None)
        except ResourceExistsError as exc:
            raise FileExistsError(f"refusing to overwrite existing blob: {blob_name}") from exc

    def set_metadata(self, blob_name: str, metadata: dict[str, str]) -> None:
        """Set non-secret metadata on an existing blob.

        Args:
            blob_name: Relative blob path inside the container.
            metadata: Key/value metadata pairs.
        """
        blob_client = self._container_client.get_blob_client(blob_name)
        blob_client.set_blob_metadata(metadata=metadata)

    def exists(self, blob_name: str) -> bool:
        """Return whether ``blob_name`` exists in the container.

        Args:
            blob_name: Relative blob path inside the container.

        Returns:
            True when the blob exists.
        """
        blob_client = self._container_client.get_blob_client(blob_name)
        return bool(blob_client.exists())

    def download_blob(self, blob_name: str) -> bytes:
        """Download and return the raw bytes of ``blob_name``.

        Args:
            blob_name: Relative blob path inside the container.

        Returns:
            The stored blob bytes.
        """
        blob_client = self._container_client.get_blob_client(blob_name)
        return bytes(blob_client.download_blob().readall())
