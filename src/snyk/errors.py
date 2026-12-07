"""Errors raised by the Snyk client and collectors."""


class SnykError(Exception):
    """A Snyk API call failed.

    Args:
        message: Description that does not include the token or a body.
        status: HTTP status, when the server responded.
    """

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class DeadlineExceeded(Exception):
    """A collector ran past its time limit."""


class ExportJobFailed(SnykError):
    """An export job reported an error status."""


class ExportPollTimeout(SnykError):
    """An export job did not finish before the poll timeout."""


class ResultShapeError(SnykError):
    """An export result entry had no recognised file URL."""


class BudgetExceeded(SnykError):
    """Another export POST would exceed the rolling hourly limit."""
