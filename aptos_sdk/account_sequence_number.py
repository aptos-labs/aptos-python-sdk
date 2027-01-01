# Copyright © Aptos Foundation
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import asyncio
import logging
import unittest
import unittest.mock
from typing import Callable, Optional

from aptos_sdk.account_address import AccountAddress
from aptos_sdk.async_client import RestClient


class AccountSequenceNumberConfig:
    """Common configuration for account number generation"""

    maximum_in_flight: int = 100
    maximum_wait_time: int = 30
    sleep_time: float = 0.01
    # How long after a resync starts every transaction sent before it has expired, in seconds.
    # Defaults to the client's ``expiration_ttl``; set it if your transactions live longer.
    transaction_expiration_time: Optional[int] = None


class AccountSequenceNumber:
    """
    A managed wrapper around sequence numbers that implements the trivial flow control used by the
    Aptos faucet:
    * Submit up to 100 transactions per account in parallel with a timeout of 20 seconds
    * If local assumes 100 are in flight, determine the actual committed state from the network
    * If there are less than 100 due to some being committed, adjust the window
    * If 100 are in flight Wait .1 seconds before re-evaluating
    * If ever waiting more than 30 seconds, log a warning and poll slowly. Once every transaction in
      flight has committed or expired, restart from the current on-chain state
    Assumptions:
    * Accounts are expected to be managed by a single AccountSequenceNumber and not used otherwise.
    * They are initialized to the current on-chain state, so if there are already transactions in
      flight, they may take some time to reset.
    * Accounts are automatically initialized if not explicitly

    Notes:
    * This is co-routine safe, that is many async tasks can be reading from this concurrently.
    * The state of an account cannot be used across multiple AccountSequenceNumber services.
    * The synchronize method will create a barrier that prevents additional next_sequence_number
      calls until it is complete.
    * This only manages the distribution of sequence numbers it does not help handle transaction
      failures.
    * If a transaction fails, you should call synchronize and wait for timeouts.
    * Mempool limits the number of transactions per account to 100, hence why we chose 100.
    """

    _client: RestClient
    _account: AccountAddress
    _lock: asyncio.Lock

    _maximum_in_flight: int = 100
    _maximum_wait_time: int = 30
    _sleep_time: float = 0.01

    # Interval between polls after waiting for longer than the maximum wait time.
    _slow_sleep_time: float = 1.0

    _last_uncommitted_number: int = 0
    _current_number: int = 0
    _initialized = False

    def __init__(
        self,
        client: RestClient,
        account: AccountAddress,
        config: AccountSequenceNumberConfig = AccountSequenceNumberConfig(),
    ):
        self._client = client
        self._account = account
        self._lock = asyncio.Lock()

        self._maximum_in_flight = config.maximum_in_flight
        self._maximum_wait_time = config.maximum_wait_time
        self._sleep_time = config.sleep_time
        self._transaction_expiration_time = (
            config.transaction_expiration_time
            if config.transaction_expiration_time is not None
            else client.client_config.expiration_ttl
        )

    async def next_sequence_number(self, block: bool = True) -> Optional[int]:
        """
        Returns the next sequence number available on this account. This leverages a lock to
        guarantee first-in, first-out ordering of requests.
        """
        async with self._lock:
            if not self._initialized:
                await self._initialize()
            # If there are more than self._maximum_in_flight in flight, wait for a slot.
            # Or at least check to see if there is a slot and exit if in non-blocking mode.
            if self._current_number - self._last_uncommitted_number >= self._maximum_in_flight:
                await self._update()
                if self._current_number - self._last_uncommitted_number >= self._maximum_in_flight:
                    if not block:
                        return None
                    await self._resync(
                        lambda acn: (
                            acn._current_number - acn._last_uncommitted_number
                            >= acn._maximum_in_flight
                        )
                    )

            next_number = self._current_number
            self._current_number += 1
        return next_number

    async def release_sequence_number(self, sequence_number: int) -> bool:
        """
        Give back a sequence number that no transaction was submitted with, so that it does not
        leave a gap that blocks the following ones. Returns False if a later number has been handed
        out already, in which case the gap can only be resolved by synchronize.
        """
        async with self._lock:
            if self._current_number != sequence_number + 1:
                return False
            self._current_number = sequence_number
            return True

    async def _initialize(self):
        """Optional initializer. called by next_sequence_number if not called prior."""
        self._current_number = await self._current_sequence_number()
        self._last_uncommitted_number = self._current_number
        self._initialized = True

    async def synchronize(self):
        """
        Poll the network until all submitted transactions have either been committed or until
        they have expired. This will prevent any calls to next_sequence_number until this called has
        returned.
        """
        async with self._lock:
            if not self._initialized:
                await self._initialize()
                return
            await self._update()
            await self._resync(lambda acn: acn._last_uncommitted_number != acn._current_number)

    async def _resync(self, check: Callable[[AccountSequenceNumber], bool]):
        """
        Polls the upstream until check returns False, this should be called within the lock.

        A sequence number can only be reused once no transaction holding it can commit any more, so
        the state is reset only after everything in flight has expired.
        """
        start_time = await self._client.current_timestamp()
        sleep_time = self._sleep_time
        while check(self):
            waited = await self._client.current_timestamp() - start_time
            if waited > self._transaction_expiration_time:
                logging.warning(f"Transactions expired, resyncing {self._account}")
                await self._initialize()
                return
            if waited > self._maximum_wait_time and sleep_time != self._slow_sleep_time:
                logging.warning(
                    f"Waited over {self._maximum_wait_time} seconds for a transaction to commit, waiting until it expires {self._account}"
                )
                sleep_time = self._slow_sleep_time
            await asyncio.sleep(sleep_time)
            await self._update()

    async def _update(self):
        self._last_uncommitted_number = await self._current_sequence_number()
        return self._last_uncommitted_number

    async def _current_sequence_number(self) -> int:
        return await self._client.account_sequence_number(self._account)


class Test(unittest.IsolatedAsyncioTestCase):
    async def test_common_path(self):
        """
        Verifies that:
        * AccountSequenceNumber returns sequential numbers starting from 0
        * When the account has been updated on-chain include that in computations 100 -> 105
        * Ensure that none is returned if the call for next_sequence_number would block
        * Ensure that synchronize completes if the value matches on-chain
        """
        # Use addCleanup for each patcher so they're stopped even if the test fails
        # partway through. patcher.stop() is idempotent so the explicit mid-test
        # stop() calls (needed to swap return values) are still safe.
        timestamp_patcher = unittest.mock.patch(
            "aptos_sdk.async_client.RestClient.current_timestamp", return_value=0.0
        )
        timestamp_patcher.start()
        self.addCleanup(timestamp_patcher.stop)

        patcher = unittest.mock.patch(
            "aptos_sdk.async_client.RestClient.account_sequence_number", return_value=0
        )
        patcher.start()
        self.addCleanup(patcher.stop)

        # Use a placeholder URL — the test never makes a real HTTP call.
        rest_client = RestClient("http://localhost:65535")
        account_sequence_number = AccountSequenceNumber(rest_client, AccountAddress.from_str("0xf"))
        last_seq_num = 0
        for seq_num in range(5):
            last_seq_num = await account_sequence_number.next_sequence_number()
            self.assertEqual(last_seq_num, seq_num)

        patcher.stop()
        patcher = unittest.mock.patch(
            "aptos_sdk.async_client.RestClient.account_sequence_number", return_value=5
        )
        patcher.start()
        self.addCleanup(patcher.stop)

        for seq_num in range(AccountSequenceNumber._maximum_in_flight):
            last_seq_num = await account_sequence_number.next_sequence_number()
            self.assertEqual(last_seq_num, seq_num + 5)

        self.assertEqual(await account_sequence_number.next_sequence_number(block=False), None)
        next_sequence_number = last_seq_num + 1
        patcher.stop()
        patcher = unittest.mock.patch(
            "aptos_sdk.async_client.RestClient.account_sequence_number",
            return_value=next_sequence_number,
        )
        patcher.start()
        self.addCleanup(patcher.stop)

        self.assertNotEqual(account_sequence_number._current_number, last_seq_num)
        await account_sequence_number.synchronize()
        self.assertEqual(account_sequence_number._current_number, next_sequence_number)
        # addCleanup handles teardown — no explicit stops needed here.

    async def test_initialize_is_retried_after_an_error(self):
        """A failed first fetch must not leave the counter at zero."""
        fetch = unittest.mock.AsyncMock(side_effect=[RuntimeError("offline"), 7])
        with unittest.mock.patch.object(RestClient, "account_sequence_number", fetch):
            numbers = AccountSequenceNumber(
                RestClient("http://localhost:65535"), AccountAddress.from_str("0xf")
            )
            with self.assertRaises(RuntimeError):
                await numbers.next_sequence_number()
            self.assertEqual(await numbers.next_sequence_number(), 7)

    async def test_synchronize_before_first_use(self):
        with unittest.mock.patch.object(
            RestClient, "account_sequence_number", unittest.mock.AsyncMock(return_value=7)
        ):
            numbers = AccountSequenceNumber(
                RestClient("http://localhost:65535"), AccountAddress.from_str("0xf")
            )
            await asyncio.wait_for(numbers.synchronize(), 5)
            self.assertEqual(await numbers.next_sequence_number(), 7)

    async def test_lost_transaction_is_reset_after_it_expires(self):
        """A transaction that never commits must neither hang nor have its number reused early."""
        now = 0.0
        polled_at = []

        async def timestamp(_client):
            nonlocal now
            now += 1
            return now

        async def on_chain(_client, _account):
            polled_at.append(now)
            await asyncio.sleep(0)
            return 7

        config = AccountSequenceNumberConfig()
        config.maximum_wait_time = 5
        config.transaction_expiration_time = 20
        config.sleep_time = 0
        with (
            unittest.mock.patch.object(RestClient, "current_timestamp", timestamp),
            unittest.mock.patch.object(RestClient, "account_sequence_number", on_chain),
            unittest.mock.patch.object(AccountSequenceNumber, "_slow_sleep_time", 0.001),
        ):
            numbers = AccountSequenceNumber(
                RestClient("http://localhost:65535"), AccountAddress.from_str("0xf"), config
            )
            self.assertEqual(await numbers.next_sequence_number(), 7)
            await asyncio.wait_for(numbers.synchronize(), 5)
            self.assertGreater(polled_at[-1], 20)
            self.assertEqual(await numbers.next_sequence_number(), 7)

    async def test_release_sequence_number(self):
        with unittest.mock.patch.object(
            RestClient, "account_sequence_number", unittest.mock.AsyncMock(return_value=7)
        ):
            numbers = AccountSequenceNumber(
                RestClient("http://localhost:65535"), AccountAddress.from_str("0xf")
            )
            self.assertEqual(await numbers.next_sequence_number(), 7)
            self.assertTrue(await numbers.release_sequence_number(7))
            self.assertEqual(await numbers.next_sequence_number(), 7)
            self.assertEqual(await numbers.next_sequence_number(), 8)
            self.assertFalse(await numbers.release_sequence_number(7))
