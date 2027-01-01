"""Transaction API — build, simulate, sign, submit, and wait for transactions."""

from __future__ import annotations

import asyncio
import time
from typing import Any

from ..account.account import Account
from ..account.multi_key_account import MultiKeyAccount
from ..bcs import Serializer
from ..config import AptosConfig
from ..crypto.keys import PublicKey
from ..errors import (
    ApiError,
    TransactionFailedError,
    TransactionSubmissionError,
    TransactionTimeoutError,
)
from ..transactions.payload import (
    EntryFunction,
    Script,
    TransactionExecutable,
    TransactionExtraConfig,
    TransactionInnerPayload,
    TransactionPayload,
)
from ..transactions.raw_transaction import RawTransaction
from ..transactions.signed_transaction import SignedTransaction
from ..types.account_address import AccountAddress
from .http_client import HttpClient, is_ambiguous, is_transient, retry_delay

# Limit for looking up a transaction after its submission had an unclear outcome.
_LOOKUP_TIMEOUT_SECS = 10.0
# Limit for the poll made when the wait deadline has just passed.
_FINAL_POLL_TIMEOUT_SECS = 1.0


class TransactionApi:
    """Full transaction pipeline: build -> simulate -> sign -> submit -> wait."""

    __slots__ = ("_config", "_client", "_chain_id")

    def __init__(self, config: AptosConfig, client: HttpClient) -> None:
        self._config = config
        self._client = client
        self._chain_id: int | None = None

    async def _get_chain_id(self) -> int:
        if self._chain_id is None:
            info = await self._client.get(self._config.node_url)
            self._chain_id = int(info["chain_id"])
        return self._chain_id

    async def build(
        self,
        sender: AccountAddress,
        payload: TransactionPayload,
        *,
        sequence_number: int | None = None,
        max_gas_amount: int | None = None,
        gas_unit_price: int | None = None,
        expiration_timestamps_secs: int | None = None,
        replay_protection_nonce: int | None = None,
    ) -> RawTransaction:
        """Build a RawTransaction, fetching sequence number and chain ID if needed.

        If replay_protection_nonce is provided, the payload is wrapped in a
        TransactionInnerPayload for orderless transaction support (AIP-123/129).
        The sequence_number is set to 0 (ignored on-chain for orderless txns).
        """
        if replay_protection_nonce is not None:
            if not isinstance(payload.value, (Script, EntryFunction)):
                got = type(payload.value).__name__
                msg = f"Orderless transactions require Script or EntryFunction payload, got {got}"
                raise TypeError(msg)
            inner = TransactionInnerPayload(
                executable=TransactionExecutable(payload.value),
                extra_config=TransactionExtraConfig(
                    replay_protection_nonce=replay_protection_nonce,
                ),
            )
            payload = TransactionPayload(inner)
            sequence_number = sequence_number if sequence_number is not None else 0

        if sequence_number is None:
            info = await self._client.get(f"{self._config.node_url}/accounts/{sender}")
            sequence_number = int(info["sequence_number"])

        chain_id = await self._get_chain_id()

        if expiration_timestamps_secs is None:
            expiration_timestamps_secs = int(time.time()) + self._config.expiration_ttl

        return RawTransaction(
            sender=sender,
            sequence_number=sequence_number,
            payload=payload,
            max_gas_amount=max_gas_amount or self._config.max_gas_amount,
            gas_unit_price=gas_unit_price or self._config.gas_unit_price,
            expiration_timestamps_secs=expiration_timestamps_secs,
            chain_id=chain_id,
        )

    async def simulate(
        self,
        raw_txn: RawTransaction,
        public_key: PublicKey,
    ) -> list[dict[str, Any]]:
        """Simulate a transaction without executing it on-chain."""
        auth = raw_txn.sign_simulated(public_key)
        signed = SignedTransaction(raw_txn, auth)
        ser = Serializer()
        signed.serialize(ser)
        url = f"{self._config.node_url}/transactions/simulate"
        return await self._client.post_bcs_for_simulation(url, ser.output())

    def sign(
        self, raw_txn: RawTransaction, account: Account | MultiKeyAccount
    ) -> SignedTransaction:
        """Sign a raw transaction (synchronous — no network call)."""
        auth = account.sign_transaction(raw_txn)
        return SignedTransaction(raw_txn, auth)

    async def submit(self, signed_txn: SignedTransaction) -> str:
        """Submit a signed transaction and return its hash.

        Transient failures are retried with the same bytes, which cannot execute twice. If a
        response is lost, the transaction is looked up by its locally computed hash, so one that
        was accepted is not reported as failed.

        Raises:
            TransactionSubmissionError: If it is unknown whether the transaction was accepted.
            ApiError: If the node rejected the transaction.
        """
        url = f"{self._config.node_url}/transactions"
        data = signed_txn.to_bytes()
        txn_hash = signed_txn.hash()
        ambiguous = False
        attempt = 0
        while True:
            try:
                result = await self._client.post_bcs(url, data, max_retries=0)
                return result["hash"]
            except ApiError as e:
                error = e
            ambiguous = ambiguous or is_ambiguous(error)
            last_attempt = attempt >= self._config.max_retries or not is_transient(error)
            # Once the outcome is ambiguous even a rejection such as SEQUENCE_NUMBER_TOO_OLD can
            # mean that an earlier attempt was accepted.
            if ambiguous and await self._is_known(txn_hash, lookups=3 if last_attempt else 1):
                return txn_hash
            if last_attempt:
                if ambiguous:
                    raise TransactionSubmissionError(txn_hash, error) from error
                raise error
            await asyncio.sleep(retry_delay(attempt))
            attempt += 1

    async def _is_known(self, txn_hash: str, lookups: int) -> bool:
        """Whether the node knows the transaction, pending or committed."""
        for lookup in range(lookups):
            if lookup > 0:
                # Another node behind the same endpoint may be slightly behind.
                await asyncio.sleep(0.5)
            try:
                await self._get_by_hash_once(
                    txn_hash, min(_LOOKUP_TIMEOUT_SECS, self._config.http_timeout_secs)
                )
                return True
            except ApiError:
                continue
        return False

    async def _get_by_hash_once(self, txn_hash: str, timeout_secs: float) -> dict[str, Any]:
        return await self._client.get(
            f"{self._config.node_url}/transactions/by_hash/{txn_hash}",
            max_retries=0,
            timeout_secs=timeout_secs,
        )

    async def wait_for_transaction(self, txn_hash: str) -> dict[str, Any]:
        """Wait for a transaction to be committed and return its result.

        Polls for up to ``config.transaction_wait_secs``, then once more.

        Raises:
            TransactionFailedError: If the transaction was committed but failed.
            TransactionTimeoutError: If it was not committed in time. It can still commit later.
            ApiError: If the node rejects the lookup for a reason that retrying cannot fix.
        """
        deadline = time.monotonic() + self._config.transaction_wait_secs
        while True:
            remaining = deadline - time.monotonic()
            last_error: ApiError | None = None
            try:
                result = await self._get_by_hash_once(
                    txn_hash,
                    min(remaining, self._config.http_timeout_secs)
                    if remaining > 0
                    else _FINAL_POLL_TIMEOUT_SECS,
                )
                if result.get("type") != "pending_transaction":
                    if not result.get("success", False):
                        raise TransactionFailedError(txn_hash, result.get("vm_status", "unknown"))
                    return result
            except ApiError as e:
                # 404: the node may not have seen the transaction yet.
                if e.status_code != 404 and not is_transient(e):
                    raise
                last_error = e
            if remaining <= 0:
                raise TransactionTimeoutError(txn_hash, last_error) from last_error
            await asyncio.sleep(max(0.0, min(1.0, deadline - time.monotonic())))

    async def sign_and_submit(
        self, raw_txn: RawTransaction, account: Account | MultiKeyAccount
    ) -> str:
        """Sign and submit a transaction, returning the hash."""
        signed = self.sign(raw_txn, account)
        return await self.submit(signed)

    async def sign_submit_and_wait(
        self, raw_txn: RawTransaction, account: Account | MultiKeyAccount
    ) -> dict[str, Any]:
        """Sign, submit, and wait for a transaction."""
        txn_hash = await self.sign_and_submit(raw_txn, account)
        return await self.wait_for_transaction(txn_hash)

    async def get_by_hash(self, txn_hash: str) -> dict[str, Any]:
        return await self._client.get(f"{self._config.node_url}/transactions/by_hash/{txn_hash}")

    async def get_by_version(self, version: int) -> dict[str, Any]:
        return await self._client.get(f"{self._config.node_url}/transactions/by_version/{version}")
