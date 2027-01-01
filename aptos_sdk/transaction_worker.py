# Copyright © Aptos Foundation
# SPDX-License-Identifier: Apache-2.0

import asyncio
import typing
import unittest
import unittest.mock

from aptos_sdk.account import Account
from aptos_sdk.account_address import AccountAddress
from aptos_sdk.account_sequence_number import AccountSequenceNumber
from aptos_sdk.async_client import RestClient
from aptos_sdk.bcs import Serializer
from aptos_sdk.errors import TransactionWorkerError
from aptos_sdk.transactions import (
    EntryFunction,
    SignedTransaction,
    TransactionArgument,
    TransactionPayload,
)


class TransactionWorker:
    """
    The TransactionWorker provides a simple framework for receiving payloads to be processed. It
    acquires new sequence numbers and calls into the callback to produce a signed transaction, and
    then submits the transaction. Every outcome is reported by next_processed_transaction: the hash,
    or the error from acquiring a sequence number, from the callback, or from submitting. The worker
    keeps running after an error.

    Note: This is not a particularly robust solution, as it lacks any framework to handle failed
    transactions with functionality like retries or checking whether the framework is online.
    This is the responsibility of a higher-level framework.
    """

    _account: Account
    _account_sequence_number: AccountSequenceNumber
    _rest_client: RestClient
    _transaction_generator: typing.Callable[[Account, int], typing.Awaitable[SignedTransaction]]
    _started: bool
    _stopped: bool
    _submit_transactions_task: typing.Optional[asyncio.Task]
    _in_flight: typing.Set[asyncio.Task]
    _processed_transactions: asyncio.Queue

    def __init__(
        self,
        account: Account,
        rest_client: RestClient,
        transaction_generator: typing.Callable[[Account, int], typing.Awaitable[SignedTransaction]],
    ):
        self._account = account
        self._account_sequence_number = AccountSequenceNumber(rest_client, account.address())
        self._account_sequence_number._maximum_wait_time = (
            rest_client.client_config.transaction_wait_in_seconds
        )
        self._rest_client = rest_client
        self._transaction_generator = transaction_generator

        self._started = False
        self._stopped = False
        self._submit_transactions_task = None
        self._in_flight = set()
        self._processed_transactions = asyncio.Queue()

    def address(self) -> AccountAddress:
        return self._account.address()

    async def _submit_transactions(self):
        failures = 0
        while True:
            sequence_number = None
            try:
                sequence_number = await self._account_sequence_number.next_sequence_number()
                transaction = await self._transaction_generator(self._account, sequence_number)
            except Exception as e:
                if sequence_number is not None:
                    await self._account_sequence_number.release_sequence_number(sequence_number)
                await self._processed_transactions.put((sequence_number, None, e))
                # Do not spin if the error persists, e.g. while the node is unreachable.
                await asyncio.sleep(min(0.1 * 2 ** min(failures, 5), 2.0))
                failures += 1
                continue
            failures = 0
            task = asyncio.create_task(self._submit_transaction(transaction, sequence_number))
            self._in_flight.add(task)
            task.add_done_callback(self._in_flight.discard)

    async def _submit_transaction(self, transaction: SignedTransaction, sequence_number: int):
        try:
            txn_hash = await self._rest_client.submit_bcs_transaction(transaction)
        except Exception as e:
            await self._processed_transactions.put((sequence_number, None, e))
        else:
            await self._processed_transactions.put((sequence_number, txn_hash, None))

    async def next_processed_transaction(
        self,
    ) -> typing.Tuple[typing.Optional[int], typing.Optional[str], typing.Optional[Exception]]:
        """
        Wait for the next outcome, in order of completion: the sequence number, and the hash or the
        error. The sequence number is None if the error occurred while acquiring one.
        """
        return await self._processed_transactions.get()

    def stop(self):
        """Stop the tasks for managing transactions"""
        if not self._started:
            raise TransactionWorkerError("Start not yet called")
        if self._stopped:
            raise TransactionWorkerError("Already stopped")
        self._stopped = True

        if self._submit_transactions_task is not None:
            self._submit_transactions_task.cancel()
        for task in self._in_flight:
            task.cancel()

    def start(self):
        """Begin the tasks for managing transactions"""
        if self._started:
            raise TransactionWorkerError("Already started")
        self._started = True

        self._submit_transactions_task = asyncio.create_task(self._submit_transactions())


class TransactionQueue:
    """Provides a queue model for pushing transactions into the TransactionWorker."""

    _client: RestClient
    _outstanding_transactions: asyncio.Queue

    def __init__(self, client: RestClient):
        self._client = client
        self._outstanding_transactions = asyncio.Queue()

    async def push(self, payload: TransactionPayload):
        await self._outstanding_transactions.put(payload)

    async def next(self, sender: Account, sequence_number: int) -> SignedTransaction:
        payload = await self._outstanding_transactions.get()
        return await self._client.create_bcs_signed_transaction(
            sender, payload, sequence_number=sequence_number
        )


class Test(unittest.IsolatedAsyncioTestCase):
    async def test_common_path(self):
        transaction_arguments = [
            TransactionArgument(AccountAddress.from_str("0xf"), Serializer.struct),
            TransactionArgument(100, Serializer.u64),
        ]
        payload = EntryFunction.natural(
            "0x1::aptos_accounts",
            "transfer",
            [],
            transaction_arguments,
        )

        seq_num_patcher = unittest.mock.patch(
            "aptos_sdk.async_client.RestClient.account_sequence_number", return_value=0
        )
        seq_num_patcher.start()
        submit_txn_patcher = unittest.mock.patch(
            "aptos_sdk.async_client.RestClient.submit_bcs_transaction",
            return_value="0xff",
        )
        submit_txn_patcher.start()

        # Placeholder URL — every network method is patched, so no real
        # HTTP request is ever issued.
        rest_client = RestClient("http://localhost:65535")
        # `RestClient.create_bcs_signed_transaction` would call `chain_id()`
        # via `create_bcs_transaction`; pre-cache it so no network is touched.
        rest_client._chain_id = 4
        txn_queue = TransactionQueue(rest_client)
        txn_worker = TransactionWorker(Account.generate(), rest_client, txn_queue.next)
        txn_worker.start()

        await txn_queue.push(payload)
        processed_txn = await txn_worker.next_processed_transaction()
        self.assertEqual(processed_txn[0], 0)
        self.assertEqual(processed_txn[1], "0xff")
        self.assertEqual(processed_txn[2], None)

        submit_txn_patcher.stop()
        exception = Exception("Power overwhelming")
        submit_txn_patcher = unittest.mock.patch(
            "aptos_sdk.async_client.RestClient.submit_bcs_transaction",
            side_effect=exception,
        )
        submit_txn_patcher.start()

        await txn_queue.push(payload)
        processed_txn = await txn_worker.next_processed_transaction()
        self.assertEqual(processed_txn[0], 1)
        self.assertEqual(processed_txn[1], None)
        self.assertEqual(processed_txn[2], exception)

        txn_worker.stop()

    async def _worker(self, generator, submit, sequence_number=None):
        """Start a worker for an account at sequence number 0 with the given behaviour."""
        for name, replacement in (
            ("account_sequence_number", sequence_number or unittest.mock.AsyncMock(return_value=0)),
            ("submit_bcs_transaction", submit),
        ):
            patcher = unittest.mock.patch.object(RestClient, name, replacement)
            patcher.start()
            self.addCleanup(patcher.stop)
        worker = TransactionWorker(
            Account.generate(), RestClient("http://localhost:65535"), generator
        )
        worker.start()
        self.addCleanup(worker.stop)
        return worker

    async def _next(self, worker):
        return await asyncio.wait_for(worker.next_processed_transaction(), 5)

    async def test_generator_error_is_reported_and_number_reused(self):
        calls = 0

        async def generator(_account, sequence_number):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise ValueError("bad payload")
            if calls > 2:
                await asyncio.sleep(60)
            return sequence_number

        async def submit(_client, transaction):
            return f"0x{transaction}"

        worker = await self._worker(generator, submit)
        number, txn_hash, error = await self._next(worker)
        self.assertEqual((number, txn_hash), (0, None))
        self.assertIsInstance(error, ValueError)
        self.assertEqual(await self._next(worker), (0, "0x0", None))

    async def test_sequence_number_error_is_reported(self):
        async def generator(_account, sequence_number):
            if sequence_number > 0:
                await asyncio.sleep(60)
            return sequence_number

        worker = await self._worker(
            generator,
            unittest.mock.AsyncMock(return_value="0xff"),
            unittest.mock.AsyncMock(side_effect=[RuntimeError("offline"), 0]),
        )
        number, txn_hash, error = await self._next(worker)
        self.assertEqual((number, txn_hash), (None, None))
        self.assertIsInstance(error, RuntimeError)
        self.assertEqual(await self._next(worker), (0, "0xff", None))

    async def test_slow_submit_does_not_block_others(self):
        async def generator(_account, sequence_number):
            if sequence_number > 1:
                await asyncio.sleep(60)
            await asyncio.sleep(0.01)
            return sequence_number

        cancelled = []

        async def submit(_client, transaction):
            if transaction == 0:
                try:
                    await asyncio.sleep(60)
                except asyncio.CancelledError:
                    cancelled.append(transaction)
                    raise
            return "0xff"

        worker = await self._worker(generator, submit)
        self.assertEqual(await self._next(worker), (1, "0xff", None))

        # Stopping cancels the submission that is still in flight.
        worker.stop()
        await asyncio.sleep(0.01)
        self.assertEqual(cancelled, [0])
        worker._stopped = False  # Let the cleanup stop it again.
