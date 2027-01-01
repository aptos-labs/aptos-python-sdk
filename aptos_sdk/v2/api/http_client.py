"""HTTP client wrapper around aiohttp with retry and connection pooling."""

from __future__ import annotations

import asyncio
from typing import Any

import aiohttp

from .._version import __version__
from ..config import AptosConfig
from ..errors import ApiError

_USER_AGENT = f"aptos-python-sdk-v2/{__version__}"
_CURSOR_HEADER = "x-aptos-cursor"
_LEDGER_VERSION_HEADER = "x-aptos-ledger-version"


def is_ambiguous(error: ApiError) -> bool:
    """Whether the server may have processed the request that raised ``error``.

    True for lost or late responses and for 5xx. A connection that was never established and a
    4xx (including 429) both mean the request had no effect.
    """
    if isinstance(error.__cause__, aiohttp.ClientConnectorError | aiohttp.ConnectionTimeoutError):
        return False
    return error.status_code in (0, 408) or error.status_code >= 500


def is_transient(error: ApiError) -> bool:
    """Whether the request that raised ``error`` may succeed if it is sent again."""
    return error.status_code in (0, 408, 429) or error.status_code >= 500


def retry_delay(attempt: int) -> float:
    return min(2**attempt * 0.25, 2.0)


class HttpClient:
    """Async HTTP client with connection pooling, retry logic, and lazy session creation."""

    __slots__ = ("_config", "_session", "_connector")

    def __init__(self, config: AptosConfig) -> None:
        self._config = config
        self._session: aiohttp.ClientSession | None = None
        self._connector: aiohttp.TCPConnector | None = None

    def _ensure_session(self) -> aiohttp.ClientSession:
        if self._session is None or self._session.closed:
            self._connector = aiohttp.TCPConnector(limit=100, limit_per_host=25)
            headers: dict[str, str] = {"User-Agent": _USER_AGENT}
            if self._config.api_key:
                headers["Authorization"] = f"Bearer {self._config.api_key}"
            self._session = aiohttp.ClientSession(
                connector=self._connector,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=self._config.http_timeout_secs),
            )
        return self._session

    async def get(self, url: str, **kwargs: Any) -> dict[str, Any]:
        return await self._request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> dict[str, Any]:
        return await self._request("POST", url, **kwargs)

    async def post_view(self, url: str, **kwargs: Any) -> list[Any]:
        """POST to a view endpoint that returns a JSON array."""
        return await self._request("POST", url, **kwargs)

    async def get_page(
        self, url: str, params: dict[str, str]
    ) -> tuple[list[dict[str, Any]], str | None, str | None]:
        """GET one page of a paginated list.

        Returns the items, the cursor of the next page (``None`` on the last page), and the
        ledger version the page was read at.
        """
        items, headers = await self._request("GET", url, params=params, with_headers=True)
        return items, headers.get(_CURSOR_HEADER), headers.get(_LEDGER_VERSION_HEADER)

    async def post_bcs_view(self, url: str, data: bytes) -> bytes:
        """POST a BCS-encoded view request and return the BCS-encoded result."""
        return await self._request(
            "POST",
            url,
            data=data,
            headers={
                "Content-Type": "application/x.aptos.view_function+bcs",
                "Accept": "application/x-bcs",
            },
            raw=True,
        )

    async def post_bcs(
        self, url: str, data: bytes, *, max_retries: int | None = None
    ) -> dict[str, Any]:
        """POST BCS-encoded bytes."""
        return await self._request(
            "POST",
            url,
            data=data,
            headers={"Content-Type": "application/x.aptos.signed_transaction+bcs"},
            max_retries=max_retries,
        )

    async def post_bcs_for_simulation(self, url: str, data: bytes) -> list[dict[str, Any]]:
        """POST BCS-encoded bytes for simulation (returns a list)."""
        return await self._request(
            "POST",
            url,
            data=data,
            headers={"Content-Type": "application/x.aptos.signed_transaction+bcs"},
            expect_list=True,
        )

    async def _request(
        self,
        method: str,
        url: str,
        *,
        expect_list: bool = False,
        raw: bool = False,
        with_headers: bool = False,
        max_retries: int | None = None,
        timeout_secs: float | None = None,
        retry_ambiguous: bool = True,
        **kwargs: Any,
    ) -> Any:
        """Send a request, retrying transient failures, and decode the response.

        Every failure to get a usable response raises :class:`ApiError`, with status 0 if there
        was no HTTP status. ``max_retries`` and ``timeout_secs`` override the configuration.
        With ``retry_ambiguous=False``, a request the server may already have processed is not
        sent again.
        """
        session = self._ensure_session()
        retries = self._config.max_retries if max_retries is None else max_retries
        if timeout_secs is not None:
            kwargs["timeout"] = aiohttp.ClientTimeout(total=timeout_secs)

        attempt = 0
        while True:
            try:
                async with session.request(method, url, **kwargs) as resp:
                    if resp.status >= 400:
                        raise ApiError(await resp.text(), resp.status)
                    body = await (resp.read() if raw else resp.json())
                    return (body, resp.headers) if with_headers else body
            except ApiError as e:
                error = e
            except (aiohttp.ClientError, TimeoutError, ValueError) as e:
                # ValueError: a success status with a body that is not JSON.
                error = ApiError(str(e) or type(e).__name__, 0)
                error.__cause__ = e

            if (
                attempt >= retries
                or not is_transient(error)
                or (not retry_ambiguous and is_ambiguous(error))
            ):
                raise error
            await asyncio.sleep(retry_delay(attempt))
            attempt += 1

    async def close(self) -> None:
        if self._session and not self._session.closed:
            await self._session.close()
        if self._connector and not self._connector.closed:
            await self._connector.close()
