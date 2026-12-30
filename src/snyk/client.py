"""Region-aware Snyk HTTP client.

Retries use tenacity: exponential backoff with jitter on 429, 5xx and
timeouts, honouring ``Retry-After``. A POST that times out after it was sent
is not retried, so a retry cannot create a second job the budget did not
count. Other 4xx responses are not retried.
"""

from __future__ import annotations

import json
import logging
import time
from collections.abc import Callable, Iterator, Mapping
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

import httpx
from tenacity import Retrying, retry_if_exception_type, stop_after_attempt, wait_random_exponential

from snyk.errors import SnykError
from snyk.versions import version_for_path

_RETRYABLE = {429}


class _Retryable(Exception):
    """Internal signal that tenacity should try the call again."""

    def __init__(self, response: httpx.Response | None) -> None:
        super().__init__("retryable")
        self.response = response


class SnykClient:
    """One HTTP client for a run.

    Args:
        token: API token. It is sent as a header and never logged.
        api_base: Region base, without ``/rest``.
        versions: Endpoint versions.
        run_id: Included in every HTTP log line.
        connect_timeout: Connect timeout in seconds.
        read_timeout: Read timeout in seconds.
        max_attempts: Attempts per call, including the first.
        transport: Optional httpx transport, used by tests.
        sleeper: Called with the retry delay. Defaults to ``time.sleep``.
    """

    def __init__(
        self,
        *,
        token: str,
        api_base: str,
        versions: Mapping[str, str],
        run_id: str,
        connect_timeout: float = 10,
        read_timeout: float = 60,
        max_attempts: int = 5,
        transport: httpx.BaseTransport | None = None,
        sleeper: Callable[[float], None] | None = None,
    ) -> None:
        self.token = token
        self.api_base = api_base.rstrip("/")
        self.rest_base = f"{self.api_base}/rest"
        self.v1_base = f"{self.api_base}/v1"
        self.versions = dict(versions)
        self.run_id = run_id
        self.max_attempts = max_attempts
        self.sleeper = sleeper or time.sleep
        self.logger = logging.getLogger("audit_keeper.http")
        timeout = httpx.Timeout(
            connect=connect_timeout,
            read=read_timeout,
            write=read_timeout,
            pool=connect_timeout,
        )
        self.http = httpx.Client(transport=transport, timeout=timeout)

    def close(self) -> None:
        """Close the underlying HTTP client."""
        self.http.close()

    def request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        """Send one REST call, with retries.

        Args:
            method: HTTP method.
            path: Absolute URL, or a path joined onto the REST base.
            params: Query parameters. ``version`` is added when missing.
            json_body: JSON:API body for requests that have one.

        Returns:
            The successful response.

        Raises:
            SnykError: The call failed after retries, or with a non-retryable
                status. The message does not include the token or the body.
        """
        url, query = self._prepare(path, params)

        def attempt() -> httpx.Response:
            started = time.perf_counter()
            try:
                response = self.http.request(
                    method,
                    url,
                    params=query or None,
                    json=json_body,
                    headers=self._headers(json_body is not None),
                )
            except httpx.TimeoutException as exc:
                self._log(method, url, None, started, attempt.attempt)
                if method.upper() == "POST":
                    raise SnykError(f"{method} {self._log_path(url)} timed out") from exc
                raise _Retryable(None) from exc
            self._log(method, url, response.status_code, started, attempt.attempt)
            if response.status_code in _RETRYABLE or response.status_code >= 500:
                raise _Retryable(response)
            if response.status_code >= 400:
                raise SnykError(
                    f"{method} {self._log_path(url)} returned {response.status_code}",
                    response.status_code,
                )
            return response

        attempt.attempt = 0

        def before(retry_state: Any) -> None:
            attempt.attempt = retry_state.attempt_number

        try:
            return self._retrying(before)(attempt)
        except _Retryable as exc:
            status = exc.response.status_code if exc.response is not None else None
            raise SnykError(
                f"{method} {self._log_path(url)} failed after {self.max_attempts} attempts",
                status,
            ) from exc

    def request_v1(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
    ) -> httpx.Response:
        """Send one V1 API call, with shared retries and structured logging.

        Args:
            method: HTTP method (for example ``GET``).
            path: Absolute URL, or a path joined onto the V1 base.
            params: Optional query parameters. No REST ``version`` is added.

        Returns:
            The successful response.

        Raises:
            SnykError: The call failed after retries, or with a non-retryable
                status.
        """
        url = path if path.startswith(("http://", "https://")) else f"{self.v1_base}/{path.lstrip('/')}"
        query = dict(params or {})
        headers = {
            "Authorization": f"token {self.token}",
            "Accept": "application/json",
        }

        def attempt() -> httpx.Response:
            started = time.perf_counter()
            try:
                response = self.http.request(
                    method,
                    url,
                    params=query or None,
                    headers=headers,
                )
            except httpx.TimeoutException as exc:
                self._log(method, url, None, started, attempt.attempt)
                raise _Retryable(None) from exc
            self._log(method, url, response.status_code, started, attempt.attempt)
            if response.status_code in _RETRYABLE or response.status_code >= 500:
                raise _Retryable(response)
            if response.status_code >= 400:
                raise SnykError(
                    f"{method} {self._log_path(url)} returned {response.status_code}",
                    response.status_code,
                )
            return response

        attempt.attempt = 0

        def before(retry_state: Any) -> None:
            attempt.attempt = retry_state.attempt_number

        try:
            return self._retrying(before)(attempt)
        except _Retryable as exc:
            status = exc.response.status_code if exc.response is not None else None
            raise SnykError(
                f"{method} {self._log_path(url)} failed after {self.max_attempts} attempts",
                status,
            ) from exc

    def paginate(self, path: str, params: dict[str, Any] | None = None) -> Iterator[httpx.Response]:
        """Follow ``links.next`` until it is absent.

        Args:
            path: First page path.
            params: Query for the first page only. Later pages use ``links.next``.

        Yields:
            Each page response, in order.
        """
        next_path: str | None = path
        next_params: dict[str, Any] | None = dict(params or {})
        while next_path:
            response = self.request("GET", next_path, params=next_params)
            yield response
            link = (response.json().get("links") or {}).get("next")
            if not link:
                break
            next_path = self.resolve_next(str(link))
            next_params = None

    def resolve_next(self, link: str) -> str:
        """Resolve a ``links.next`` value against the REST base.

        Args:
            link: Absolute URL or path such as ``/orgs/abc/projects?...``.

        Returns:
            An absolute URL.
        """
        if link.startswith("http://") or link.startswith("https://"):
            return link
        path = link.lstrip("/")
        if path.startswith("rest/"):
            path = path[len("rest/") :]
        return self.rest_base + "/" + path

    def iter_download(self, url: str) -> Iterator[bytes]:
        """Yield a signed export file. The token is not sent.

        Args:
            url: File URL from an export result.

        Yields:
            Body chunks.

        Raises:
            SnykError: The download failed.
        """
        attempt = 0
        while True:
            attempt += 1
            started = time.perf_counter()
            try:
                with self.http.stream("GET", url, headers={"Accept": "*/*"}) as response:
                    self._log("GET", url, response.status_code, started, attempt, signed=True)
                    if response.status_code in _RETRYABLE or response.status_code >= 500:
                        if attempt >= self.max_attempts:
                            raise SnykError("download failed after retries", response.status_code)
                        self.sleeper(self._retry_delay(response, attempt))
                        continue
                    if response.status_code >= 400:
                        raise SnykError(
                            f"download returned {response.status_code}",
                            response.status_code,
                        )
                    yield from response.iter_bytes()
                    return
            except httpx.TimeoutException as exc:
                self._log("GET", url, None, started, attempt, signed=True)
                if attempt >= self.max_attempts:
                    raise SnykError("download timed out") from exc
                self.sleeper(self._retry_delay(None, attempt))

    def _retrying(self, before: Callable[[Any], None]) -> Retrying:
        return Retrying(
            sleep=self.sleeper,
            stop=stop_after_attempt(self.max_attempts),
            wait=self._wait(),
            retry=retry_if_exception_type(_Retryable),
            before=before,
            reraise=True,
        )

    def _wait(self) -> Callable[[Any], float]:
        def wait(retry_state: Any) -> float:
            exc = retry_state.outcome.exception() if retry_state.outcome else None
            response = getattr(exc, "response", None)
            return self._retry_delay(response, retry_state.attempt_number)

        return wait

    def _retry_delay(self, response: httpx.Response | None, attempt: int) -> float:
        """Return the backoff delay, at least ``Retry-After`` when present."""
        fallback = wait_random_exponential(multiplier=0.5, max=30)
        state = type("State", (), {"attempt_number": attempt})()
        delay = float(fallback(state))
        if response is None:
            return delay
        header = response.headers.get("Retry-After")
        if not header:
            return delay
        try:
            return max(delay, float(header))
        except ValueError:
            parsed = _http_date(header)
            return delay if parsed is None else max(delay, parsed)

    def _prepare(self, path: str, params: dict[str, Any] | None) -> tuple[str, dict[str, Any]]:
        query = dict(params or {})
        if path.startswith("http://") or path.startswith("https://"):
            return path, query
        relative = path if path.startswith("/") else f"/{path}"
        if "version" not in query and "version=" not in relative:
            query["version"] = version_for_path(relative, self.versions)
        return self.rest_base + relative, query

    def _headers(self, has_body: bool) -> dict[str, str]:
        headers = {
            "Authorization": f"token {self.token}",
            "Accept": "application/vnd.api+json",
        }
        if has_body:
            headers["Content-Type"] = "application/vnd.api+json"
        return headers

    def _log(
        self,
        method: str,
        url: str,
        status: int | None,
        started: float,
        attempt: int,
        *,
        signed: bool = False,
    ) -> None:
        payload = {
            "method": method,
            "path": self._log_path(url, signed=signed),
            "status": status,
            "duration_ms": int((time.perf_counter() - started) * 1000),
            "run_id": self.run_id,
            "attempt": attempt,
        }
        self.logger.info(json.dumps(payload))

    def _log_path(self, url: str, *, signed: bool = False) -> str:
        parts = urlsplit(url)
        if signed or parts.scheme:
            return f"{parts.scheme}://{parts.netloc}{parts.path}" if parts.scheme else parts.path
        return parts.path


def _http_date(value: str) -> float | None:
    """Return seconds until an HTTP-date ``Retry-After``, if it parses."""
    try:
        moment = datetime.strptime(value, "%a, %d %b %Y %H:%M:%S GMT").replace(tzinfo=timezone.utc)
    except ValueError:
        return None
    return max(0.0, (moment - datetime.now(timezone.utc)).total_seconds())
