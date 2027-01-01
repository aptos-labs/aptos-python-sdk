"""Unit tests for TransactionApi — build, simulate, sign, submit, wait pipeline."""

import asyncio
import time

import aiohttp
import pytest
from aiohttp import web
from aiohttp.test_utils import TestServer
from aioresponses import aioresponses

from aptos_sdk_v2.account.account import Account
from aptos_sdk_v2.api.http_client import HttpClient
from aptos_sdk_v2.api.transaction_api import TransactionApi
from aptos_sdk_v2.config import AptosConfig
from aptos_sdk_v2.errors import (
    ApiError,
    TransactionFailedError,
    TransactionSubmissionError,
    TransactionTimeoutError,
)
from aptos_sdk_v2.transactions.payload import EntryFunction, TransactionPayload
from aptos_sdk_v2.transactions.raw_transaction import RawTransaction
from aptos_sdk_v2.types.account_address import AccountAddress
from aptos_sdk_v2.types.type_tag import StructTag, TypeTag

NODE = "https://fullnode.devnet.aptoslabs.com/v1"
SENDER = AccountAddress.from_str("0x1")
RECIPIENT = AccountAddress.from_str("0x2")


def _dummy_payload():
    """Create a minimal transfer payload for testing."""
    from aptos_sdk_v2.bcs import Serializer
    from aptos_sdk_v2.transactions.payload import TransactionArgument

    ef = EntryFunction.natural(
        "0x1::coin",
        "transfer",
        [TypeTag(StructTag.from_str("0x1::aptos_coin::AptosCoin"))],
        [
            TransactionArgument(RECIPIENT, Serializer.struct),
            TransactionArgument(1000, Serializer.u64),
        ],
    )
    return TransactionPayload(ef)


@pytest.fixture
def config():
    return AptosConfig(transaction_wait_secs=5)


@pytest.fixture
async def api(config):
    client = HttpClient(config)
    yield TransactionApi(config, client)
    await client.close()


@pytest.fixture
def fast_sleep(monkeypatch):
    """Make the delays between attempts instantaneous."""
    sleep = asyncio.sleep
    monkeypatch.setattr(asyncio, "sleep", lambda _secs: sleep(0))


@pytest.fixture
def account():
    return Account.generate()


class TestBuild:
    async def test_build_fetches_seq_and_chain_id(self, api):
        with aioresponses() as m:
            m.get(f"{NODE}/accounts/{SENDER}", payload={"sequence_number": "7"})
            m.get(NODE, payload={"chain_id": 4})
            raw = await api.build(SENDER, _dummy_payload())
            assert raw.sequence_number == 7
            assert raw.chain_id == 4
            assert raw.sender == SENDER

    async def test_build_with_explicit_sequence_number(self, api):
        with aioresponses() as m:
            m.get(NODE, payload={"chain_id": 4})
            raw = await api.build(SENDER, _dummy_payload(), sequence_number=99)
            assert raw.sequence_number == 99
            assert raw.chain_id == 4

    async def test_chain_id_cached(self, api):
        with aioresponses() as m:
            m.get(f"{NODE}/accounts/{SENDER}", payload={"sequence_number": "0"})
            m.get(NODE, payload={"chain_id": 4})
            await api.build(SENDER, _dummy_payload())

        # Second build should NOT need a chain_id fetch
        with aioresponses() as m:
            m.get(f"{NODE}/accounts/{SENDER}", payload={"sequence_number": "1"})
            raw = await api.build(SENDER, _dummy_payload())
            assert raw.chain_id == 4
            assert raw.sequence_number == 1

    async def test_build_uses_config_defaults(self, api, config):
        with aioresponses() as m:
            m.get(f"{NODE}/accounts/{SENDER}", payload={"sequence_number": "0"})
            m.get(NODE, payload={"chain_id": 4})
            raw = await api.build(SENDER, _dummy_payload())
            assert raw.max_gas_amount == 2_000_000
            assert raw.max_gas_amount == config.max_gas_amount
            assert raw.gas_unit_price == config.gas_unit_price

    async def test_build_custom_gas(self, api):
        with aioresponses() as m:
            m.get(f"{NODE}/accounts/{SENDER}", payload={"sequence_number": "0"})
            m.get(NODE, payload={"chain_id": 4})
            raw = await api.build(SENDER, _dummy_payload(), max_gas_amount=5000, gas_unit_price=200)
            assert raw.max_gas_amount == 5000
            assert raw.gas_unit_price == 200

    async def test_build_custom_expiration(self, api):
        with aioresponses() as m:
            m.get(f"{NODE}/accounts/{SENDER}", payload={"sequence_number": "0"})
            m.get(NODE, payload={"chain_id": 4})
            raw = await api.build(SENDER, _dummy_payload(), expiration_timestamps_secs=9999999)
            assert raw.expiration_timestamps_secs == 9999999


class TestSimulate:
    async def test_simulate(self, api, account):
        with aioresponses() as m:
            m.get(f"{NODE}/accounts/{account.address}", payload={"sequence_number": "0"})
            m.get(NODE, payload={"chain_id": 4})
            raw = await api.build(account.address, _dummy_payload())

        with aioresponses() as m:
            m.post(
                f"{NODE}/transactions/simulate",
                payload=[{"success": True, "gas_used": "100"}],
            )
            result = await api.simulate(raw, account.public_key)
            assert isinstance(result, list)
            assert result[0]["success"] is True


class TestSubmit:
    async def test_submit_returns_hash(self, api, account):
        with aioresponses() as m:
            m.get(f"{NODE}/accounts/{account.address}", payload={"sequence_number": "0"})
            m.get(NODE, payload={"chain_id": 4})
            raw = await api.build(account.address, _dummy_payload())

        signed = api.sign(raw, account)
        with aioresponses() as m:
            m.post(f"{NODE}/transactions", payload={"hash": "0xabc123"})
            result = await api.submit(signed)
            assert result == "0xabc123"


class TestWaitForTransaction:
    async def test_immediate_success(self, api):
        with aioresponses() as m:
            m.get(
                f"{NODE}/transactions/by_hash/0xabc",
                payload={"type": "user_transaction", "success": True, "hash": "0xabc"},
            )
            result = await api.wait_for_transaction("0xabc")
            assert result["success"] is True

    async def test_pending_then_success(self, api):
        with aioresponses() as m:
            m.get(
                f"{NODE}/transactions/by_hash/0xabc",
                payload={"type": "pending_transaction"},
            )
            m.get(
                f"{NODE}/transactions/by_hash/0xabc",
                payload={"type": "user_transaction", "success": True},
            )
            result = await api.wait_for_transaction("0xabc")
            assert result["success"] is True

    async def test_failed_raises(self, api):
        with aioresponses() as m:
            m.get(
                f"{NODE}/transactions/by_hash/0xfail",
                payload={
                    "type": "user_transaction",
                    "success": False,
                    "vm_status": "ABORT_CODE",
                },
            )
            with pytest.raises(TransactionFailedError) as exc_info:
                await api.wait_for_transaction("0xfail")
            assert exc_info.value.txn_hash == "0xfail"
            assert exc_info.value.vm_status == "ABORT_CODE"

    async def test_timeout_raises(self, fast_sleep):
        config = AptosConfig(transaction_wait_secs=0)
        client = HttpClient(config)
        try:
            with aioresponses() as m:
                url = f"{NODE}/transactions/by_hash/0xtimeout"
                m.get(url, payload={"type": "pending_transaction"}, repeat=True)
                with pytest.raises(TransactionTimeoutError) as exc_info:
                    await TransactionApi(config, client).wait_for_transaction("0xtimeout")
        finally:
            await client.close()
        assert exc_info.value.txn_hash == "0xtimeout"
        assert exc_info.value.last_error is None

    async def test_deadline_bounds_a_hanging_node(self):
        """A request that never completes must not outlive the deadline."""

        async def hang(request):
            await asyncio.sleep(30)

        app = web.Application()
        app.router.add_get("/v1/transactions/by_hash/{hash}", hang)
        server = TestServer(app)
        await server.start_server()
        config = AptosConfig(
            fullnode_url=str(server.make_url("/v1")), transaction_wait_secs=1, max_retries=3
        )
        client = HttpClient(config)
        try:
            started = time.monotonic()
            with pytest.raises(TransactionTimeoutError) as exc_info:
                await TransactionApi(config, client).wait_for_transaction("0xslow")
            assert time.monotonic() - started < 5
            assert exc_info.value.last_error.status_code == 0
        finally:
            await client.close()
            await server.close()

    @pytest.mark.parametrize("status", [404, 408, 429, 500, 503])
    async def test_retryable_status_is_polled_again(self, api, fast_sleep, status):
        url = f"{NODE}/transactions/by_hash/0xabc"
        with aioresponses() as m:
            m.get(url, status=status)
            m.get(url, payload={"type": "user_transaction", "success": True})
            assert (await api.wait_for_transaction("0xabc"))["success"] is True

    async def test_other_client_error_surfaces_at_once(self, api):
        with aioresponses() as m:
            m.get(f"{NODE}/transactions/by_hash/0xbad", status=400, body="bad hash")
            with pytest.raises(ApiError) as exc_info:
                await api.wait_for_transaction("0xbad")
            assert exc_info.value.status_code == 400

    async def test_transient_api_error_then_success(self):
        """Error must propagate out of HttpClient to trigger wait_for_transaction's handler."""
        config = AptosConfig(transaction_wait_secs=5, max_retries=0)
        client = HttpClient(config)
        api = TransactionApi(config, client)
        try:
            with aioresponses() as m:
                # max_retries=0 → HttpClient raises immediately on 500
                m.get(
                    f"{NODE}/transactions/by_hash/0xretry",
                    status=500,
                    body="server error",
                )
                m.get(
                    f"{NODE}/transactions/by_hash/0xretry",
                    payload={"type": "user_transaction", "success": True},
                )
                result = await api.wait_for_transaction("0xretry")
                assert result["success"] is True
        finally:
            await client.close()


class TestSignAndSubmit:
    async def test_sign_and_submit(self, api, account):
        with aioresponses() as m:
            m.get(f"{NODE}/accounts/{account.address}", payload={"sequence_number": "0"})
            m.get(NODE, payload={"chain_id": 4})
            raw = await api.build(account.address, _dummy_payload())

        with aioresponses() as m:
            m.post(f"{NODE}/transactions", payload={"hash": "0xsubmitted"})
            result = await api.sign_and_submit(raw, account)
            assert result == "0xsubmitted"


class TestSignSubmitAndWait:
    async def test_full_pipeline(self, api, account):
        with aioresponses() as m:
            m.get(f"{NODE}/accounts/{account.address}", payload={"sequence_number": "0"})
            m.get(NODE, payload={"chain_id": 4})
            raw = await api.build(account.address, _dummy_payload())

        with aioresponses() as m:
            m.post(f"{NODE}/transactions", payload={"hash": "0xfull"})
            m.get(
                f"{NODE}/transactions/by_hash/0xfull",
                payload={"type": "user_transaction", "success": True, "hash": "0xfull"},
            )
            result = await api.sign_submit_and_wait(raw, account)
            assert result["success"] is True


class TestGetters:
    async def test_get_by_hash(self, api):
        with aioresponses() as m:
            m.get(
                f"{NODE}/transactions/by_hash/0xabc",
                payload={"hash": "0xabc", "type": "user_transaction"},
            )
            result = await api.get_by_hash("0xabc")
            assert result["hash"] == "0xabc"

    async def test_get_by_version(self, api):
        with aioresponses() as m:
            m.get(
                f"{NODE}/transactions/by_version/42",
                payload={"version": "42", "type": "user_transaction"},
            )
            result = await api.get_by_version(42)
            assert result["version"] == "42"


class TestAmbiguousSubmit:
    """A submission whose response was lost is resolved by looking up the local hash."""

    @pytest.fixture
    def signed(self, api, account):
        raw = RawTransaction(
            sender=account.address,
            sequence_number=0,
            payload=_dummy_payload(),
            max_gas_amount=1000,
            gas_unit_price=100,
            expiration_timestamps_secs=2_000_000_000,
            chain_id=4,
        )
        return api.sign(raw, account)

    def _lookup_url(self, signed):
        return f"{NODE}/transactions/by_hash/{signed.hash()}"

    @pytest.mark.parametrize(
        "lost",
        [
            {"exception": aiohttp.ServerDisconnectedError()},
            {"exception": TimeoutError()},
            {"status": 503},
        ],
    )
    async def test_accepted_transaction_is_found(self, api, signed, fast_sleep, lost):
        with aioresponses() as m:
            m.post(f"{NODE}/transactions", **lost)
            m.get(self._lookup_url(signed), payload={"type": "pending_transaction"})
            assert await api.submit(signed) == signed.hash()

    async def test_rejected_retry_of_accepted_transaction(self, api, signed, fast_sleep):
        """SEQUENCE_NUMBER_TOO_OLD on a retry means the first attempt went through."""
        with aioresponses() as m:
            m.post(f"{NODE}/transactions", status=500)
            m.get(self._lookup_url(signed), status=404)
            m.post(f"{NODE}/transactions", status=400, body="SEQUENCE_NUMBER_TOO_OLD")
            m.get(self._lookup_url(signed), status=404)
            m.get(self._lookup_url(signed), payload={"type": "user_transaction"})
            assert await api.submit(signed) == signed.hash()

    async def test_unknown_outcome_carries_the_hash(self, api, signed, fast_sleep):
        with aioresponses() as m:
            m.post(f"{NODE}/transactions", status=503, repeat=True)
            m.get(self._lookup_url(signed), status=404, repeat=True)
            with pytest.raises(TransactionSubmissionError) as exc_info:
                await api.submit(signed)
        assert exc_info.value.txn_hash == signed.hash()
        assert exc_info.value.status_code == 503
        assert isinstance(exc_info.value, ApiError)

    async def test_plain_rejection_is_an_api_error(self, api, signed):
        with aioresponses() as m:
            m.post(f"{NODE}/transactions", status=400, body="INVALID_SIGNATURE")
            with pytest.raises(ApiError) as exc_info:
                await api.submit(signed)
        assert type(exc_info.value) is ApiError

    async def test_rate_limited_submit_is_resent_without_lookup(self, api, signed, fast_sleep):
        with aioresponses() as m:
            m.post(f"{NODE}/transactions", status=429)
            m.post(f"{NODE}/transactions", payload={"hash": signed.hash()})
            assert await api.submit(signed) == signed.hash()
            assert all(method == "POST" for method, _ in m.requests)
