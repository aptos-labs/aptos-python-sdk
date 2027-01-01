"""Account API — query account info, resources, modules, and balances."""

from __future__ import annotations

from typing import Any

from ..config import AptosConfig
from ..types.account_address import AccountAddress
from .http_client import HttpClient


class AccountApi:
    """Account-related queries."""

    __slots__ = ("_config", "_client")

    def __init__(self, config: AptosConfig, client: HttpClient) -> None:
        self._config = config
        self._client = client

    async def get_info(self, address: AccountAddress) -> dict[str, Any]:
        url = f"{self._config.node_url}/accounts/{address}"
        return await self._client.get(url)

    async def get_sequence_number(self, address: AccountAddress) -> int:
        info = await self.get_info(address)
        return int(info["sequence_number"])

    async def get_balance(
        self, address: AccountAddress, asset_type: str = "0x1::aptos_coin::AptosCoin"
    ) -> int:
        """Get the balance of a coin or fungible asset for an address.

        Uses the /accounts/{address}/balance/{asset_type} REST endpoint
        which handles both legacy coins and fungible assets.
        """
        url = f"{self._config.node_url}/accounts/{address}/balance/{asset_type}"
        result: Any = await self._client.get(url)
        return int(result)

    async def get_resource(self, address: AccountAddress, resource_type: str) -> dict[str, Any]:
        url = f"{self._config.node_url}/accounts/{address}/resource/{resource_type}"
        return await self._client.get(url)

    async def get_resources(self, address: AccountAddress) -> list[dict[str, Any]]:
        """Get every resource of an account, following pagination."""
        return await self._get_all_pages(address, "resources")

    async def get_modules(self, address: AccountAddress) -> list[dict[str, Any]]:
        """Get every module of an account, following pagination."""
        return await self._get_all_pages(address, "modules")

    async def get_resources_page(
        self,
        address: AccountAddress,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        ledger_version: int | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Get one page of resources and the cursor of the next page (``None`` on the last).

        Pass the same ``ledger_version`` for every page to read a consistent snapshot.
        """
        items, next_cursor, _ = await self._get_page(
            address, "resources", limit, cursor, ledger_version
        )
        return items, next_cursor

    async def get_modules_page(
        self,
        address: AccountAddress,
        *,
        limit: int | None = None,
        cursor: str | None = None,
        ledger_version: int | None = None,
    ) -> tuple[list[dict[str, Any]], str | None]:
        """Get one page of modules and the cursor of the next page (``None`` on the last).

        Pass the same ``ledger_version`` for every page to read a consistent snapshot.
        """
        items, next_cursor, _ = await self._get_page(
            address, "modules", limit, cursor, ledger_version
        )
        return items, next_cursor

    async def _get_page(
        self,
        address: AccountAddress,
        kind: str,
        limit: int | None,
        cursor: str | None,
        ledger_version: int | str | None,
    ) -> tuple[list[dict[str, Any]], str | None, str | None]:
        params = {"limit": limit, "start": cursor, "ledger_version": ledger_version}
        return await self._client.get_page(
            f"{self._config.node_url}/accounts/{address}/{kind}",
            {key: str(value) for key, value in params.items() if value is not None},
        )

    async def _get_all_pages(self, address: AccountAddress, kind: str) -> list[dict[str, Any]]:
        items, cursor, version = await self._get_page(address, kind, None, None, None)
        while cursor is not None:
            # Read the remaining pages at the version of the first one.
            page, cursor, _ = await self._get_page(address, kind, None, cursor, version)
            items.extend(page)
        return items
