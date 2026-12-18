"""Azure Blob Storage integration."""

from integrations.azure.client import AzureBlobClient
from integrations.azure.sink import AzureBlobSink

__all__ = ["AzureBlobClient", "AzureBlobSink"]
