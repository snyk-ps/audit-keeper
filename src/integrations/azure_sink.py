"""Azure Blob sink stub.

The follow-up change ``add-azure-blob-sink`` is expected to upload with
``DefaultAzureCredential``, overwrite disabled (``If-None-Match: *``), blob
metadata ``run_id`` and ``sha256``, a write-only identity, and the manifest
last. This class only validates settings and then refuses to run.
"""

from __future__ import annotations

from typing import BinaryIO

from integrations.sink import WriteResult


class AzureBlobSink:
    """Validate Azure settings and report that delivery is not implemented.

    Args:
        account_url: Storage account URL. Must be https.
        container: Container name.

    Raises:
        ValueError: The URL is not https or the container is empty.
    """

    def __init__(self, account_url: str, container: str) -> None:
        if not account_url.startswith("https://"):
            raise ValueError("AZURE_STORAGE_ACCOUNT_URL must be an https URL")
        if not container:
            raise ValueError("AZURE_CONTAINER is missing")
        self.account_url = account_url
        self.container = container

    def ensure_available(self) -> None:
        """Refuse to run until Azure delivery exists.

        Raises:
            NotImplementedError: Always. The message names the follow-up.
        """
        raise NotImplementedError(
            "Azure delivery is not implemented yet; see the follow-up change add-azure-blob-sink"
        )

    def write(
        self,
        path: str,
        data: bytes | BinaryIO,
        metadata: dict[str, str],
    ) -> WriteResult:
        """Refuse a write.

        Args:
            path: Ignored.
            data: Ignored.
            metadata: Ignored.

        Raises:
            NotImplementedError: Always.
        """
        del path, data, metadata
        self.ensure_available()
        raise NotImplementedError

    def exists(self, path: str) -> bool:
        """Refuse an existence check.

        Args:
            path: Ignored.

        Raises:
            NotImplementedError: Always.
        """
        del path
        self.ensure_available()
        return False
