"""Unit tests for MultiKey public keys, signatures, authenticators, and accounts."""

from __future__ import annotations

import hashlib

import pytest

from aptos_sdk_v2 import Account, MultiKeyAccount
from aptos_sdk_v2.bcs import Deserializer, Serializer
from aptos_sdk_v2.crypto import (
    AnyPublicKey,
    AnySignature,
    Ed25519PrivateKey,
    Ed25519Signature,
    MlDsa44PrivateKey,
    MlDsa44PublicKey,
    MlDsa44Signature,
    MultiKey,
    MultiKeyPublicKey,
    MultiKeySignature,
    Secp256k1PrivateKey,
    SlhDsaSha2128sPrivateKey,
    SlhDsaSha2128sPublicKey,
    SlhDsaSha2128sSignature,
)
from aptos_sdk_v2.crypto.multi_key import (
    MAX_TRANSACTION_SIZE_IN_BYTES,
    bitmap_indices,
    bitmap_num_bytes,
    create_bitmap,
    ensure_fits_max_transaction_size,
    preferred_signer_indices,
    signed_transaction_size_lower_bound,
    simulation_signature,
)
from aptos_sdk_v2.errors import (
    BcsDeserializationError,
    InvalidKeyError,
    InvalidSignatureError,
    TransactionTooLargeError,
)
from aptos_sdk_v2.transactions import (
    AccountAuthenticator,
    Authenticator,
    EntryFunction,
    FeePayerAuthenticator,
    FeePayerRawTransaction,
    MultiAgentAuthenticator,
    MultiAgentRawTransaction,
    MultiKeyAuthenticator,
    RawTransaction,
    SignedTransaction,
    TransactionArgument,
    TransactionPayload,
)
from aptos_sdk_v2.types import AccountAddress

MSG = b"multi-key message"


def _bcs(value) -> bytes:
    ser = Serializer()
    value.serialize(ser)
    return ser.output()


def _uleb(value: int) -> bytes:
    ser = Serializer()
    ser.uleb128(value)
    return ser.output()


@pytest.fixture(scope="module")
def ed_keys() -> list[Ed25519PrivateKey]:
    return [Ed25519PrivateKey.from_hex(bytes([i]) * 32, strict=False) for i in range(1, 4)]


@pytest.fixture(scope="module")
def secp_key() -> Secp256k1PrivateKey:
    return Secp256k1PrivateKey.generate()


@pytest.fixture(scope="module")
def slh_key() -> SlhDsaSha2128sPrivateKey:
    return SlhDsaSha2128sPrivateKey(bytes(range(48)))


@pytest.fixture(scope="module")
def mixed(ed_keys, secp_key, slh_key):
    """2-of-3 [Ed25519, Secp256k1, SLH-DSA]."""
    keys = [ed_keys[0], secp_key, slh_key]
    return keys, MultiKeyPublicKey([k.public_key() for k in keys], 2)


def _raw(sender: AccountAddress) -> RawTransaction:
    return RawTransaction(
        sender=sender,
        sequence_number=1,
        payload=TransactionPayload(
            EntryFunction.natural(
                "0x1::aptos_account",
                "transfer",
                [],
                [
                    TransactionArgument(AccountAddress.from_str("0x2"), Serializer.struct),
                    TransactionArgument(5, Serializer.u64),
                ],
            )
        ),
        max_gas_amount=1000,
        gas_unit_price=100,
        expiration_timestamps_secs=1_900_000_000,
        chain_id=4,
    )


# --- Bitmap ---


class TestBitmap:
    @pytest.mark.parametrize(("num_keys", "length"), [(1, 1), (8, 1), (9, 2), (24, 3), (32, 4)])
    def test_length_is_ceil_num_keys_over_8(self, num_keys, length):
        assert bitmap_num_bytes(num_keys) == length
        assert len(create_bitmap([], num_keys)) == length

    def test_msb_first(self):
        assert create_bitmap([0], 2) == b"\x80"
        assert create_bitmap([0, 1], 2) == b"\xc0"
        assert create_bitmap([7], 8) == b"\x01"
        assert create_bitmap([8], 9) == b"\x00\x80"
        assert create_bitmap([0, 9, 31], 32) == b"\x80\x40\x00\x01"
        assert bitmap_indices(b"\x80\x40\x00\x01") == [0, 9, 31]
        # aptos-bitvec doc example: [0b0001_0000, 0, 0, 0b0000_0001] -> bits 3 and 31
        assert bitmap_indices(bytes([0b0001_0000, 0, 0, 1])) == [3, 31]

    @pytest.mark.parametrize("indices", [[2], [-1], [0, 0], [True]])
    def test_invalid_indices(self, indices):
        with pytest.raises(InvalidSignatureError):
            create_bitmap(indices, 2)

    @pytest.mark.parametrize("num_keys", [0, 33])
    def test_invalid_num_keys(self, num_keys):
        with pytest.raises(InvalidSignatureError):
            create_bitmap([0], num_keys)


# --- MultiKeyPublicKey ---


class TestMultiKeyPublicKey:
    def test_wraps_and_serializes(self, ed_keys):
        pks = [k.public_key() for k in ed_keys[:2]]
        mk = MultiKeyPublicKey(pks, 1)
        assert MultiKey is MultiKeyPublicKey
        assert all(isinstance(pk, AnyPublicKey) for pk in mk.public_keys)
        expected = b"\x02" + b"".join(_bcs(AnyPublicKey(pk)) for pk in pks) + b"\x01"
        assert mk.to_crypto_bytes() == expected
        assert MultiKeyPublicKey.from_bytes(expected) == mk
        assert MultiKeyPublicKey([AnyPublicKey(pk) for pk in pks], 1) == mk
        assert hash(mk) == hash(MultiKeyPublicKey(pks, 1))
        assert mk != MultiKeyPublicKey(pks, 2)
        assert mk.__eq__(object()) is NotImplemented
        assert str(mk) == "0x" + expected.hex()
        assert repr(mk) == "MultiKeyPublicKey(1-of-2)"
        assert mk.threshold == mk.signatures_required == 1
        assert len(mk) == 2

    def test_auth_key_scheme_3(self, mixed):
        _, mk = mixed
        expected = hashlib.sha3_256(mk.to_crypto_bytes() + b"\x03").digest()
        assert mk.auth_key().data == expected
        assert mk.account_address() == AccountAddress(expected)

    def test_get_index(self, mixed, ed_keys):
        keys, mk = mixed
        for i, k in enumerate(keys):
            assert mk.get_index(k.public_key()) == i
            assert mk.get_index(AnyPublicKey(k.public_key())) == i
        with pytest.raises(InvalidKeyError):
            mk.get_index(ed_keys[2].public_key())

    @pytest.mark.parametrize(("num_keys", "required"), [(0, 1), (2, 0), (2, 3), (33, 1)])
    def test_invalid_construction(self, ed_keys, num_keys, required):
        pk = ed_keys[0].public_key()
        with pytest.raises(InvalidKeyError):
            MultiKeyPublicKey([pk] * num_keys, required)

    def test_non_int_threshold(self, ed_keys):
        with pytest.raises(InvalidKeyError):
            MultiKeyPublicKey([ed_keys[0].public_key()], True)  # type: ignore[arg-type]

    def test_max_32_keys(self, ed_keys):
        mk = MultiKeyPublicKey([ed_keys[0].public_key()] * 32, 32)
        assert MultiKeyPublicKey.from_bytes(mk.to_crypto_bytes()) == mk

    def test_deserialize_rejects_malformed(self, ed_keys):
        good = MultiKeyPublicKey([ed_keys[0].public_key()], 1).to_crypto_bytes()
        any_pk = good[1:-1]
        cases = {
            "trailing": (good + b"\x00", BcsDeserializationError),
            "threshold 0": (good[:-1] + b"\x00", InvalidKeyError),
            "threshold > n": (good[:-1] + b"\x02", InvalidKeyError),
            "no keys": (b"\x00\x01", InvalidKeyError),
            "33 keys": (_uleb(33) + any_pk * 33 + b"\x01", InvalidKeyError),
            "non-canonical count": (b"\x81\x00" + any_pk + b"\x01", BcsDeserializationError),
            "unknown variant": (b"\x01\x09" + any_pk[1:] + b"\x01", InvalidKeyError),
            "truncated": (good[:-2], BcsDeserializationError),
            "missing threshold": (good[:-1], BcsDeserializationError),
            "bad slh length": (b"\x01\x05\x1f" + b"\x00" * 31 + b"\x01", InvalidKeyError),
        }
        for name, (data, exc) in cases.items():
            with pytest.raises(exc):
                MultiKeyPublicKey.from_bytes(data)
                pytest.fail(name)


# --- MultiKeySignature ---


class TestMultiKeySignature:
    def _ed_sig(self, key: Ed25519PrivateKey) -> Ed25519Signature:
        return key.sign(MSG)

    def test_from_indexed_sorts(self, ed_keys):
        s0, s2 = self._ed_sig(ed_keys[0]), self._ed_sig(ed_keys[2])
        sig = MultiKeySignature.from_indexed([(2, s2), (0, s0)], 3)
        assert sig.indices() == [0, 2]
        assert sig.bitmap == b"\xa0"
        assert [s.inner for s in sig.signatures] == [s0, s2]
        expected = b"\x02" + _bcs(AnySignature(s0)) + _bcs(AnySignature(s2)) + b"\x01\xa0"
        assert sig.data() == expected
        assert MultiKeySignature.from_bytes(expected) == sig
        assert hash(sig) == hash(MultiKeySignature.from_bytes(expected))
        assert str(sig) == "0x" + expected.hex()
        assert repr(sig) == "MultiKeySignature(indices=[0, 2])"
        assert sig.__eq__(object()) is NotImplemented

    def test_from_indexed_rejects_duplicate_and_out_of_range(self, ed_keys):
        s = self._ed_sig(ed_keys[0])
        with pytest.raises(InvalidSignatureError):
            MultiKeySignature.from_indexed([(0, s), (0, s)], 2)
        with pytest.raises(InvalidSignatureError):
            MultiKeySignature.from_indexed([(2, s)], 2)

    def test_four_byte_bitmap_round_trips_byte_for_byte(self, ed_keys):
        # The TypeScript SDK always emits a 4-byte bitmap; aptos-core accepts it.
        s = self._ed_sig(ed_keys[0])
        data = b"\x01" + _bcs(AnySignature(s)) + b"\x04\x80\x00\x00\x00"
        sig = MultiKeySignature.from_bytes(data)
        assert sig.bitmap == b"\x80\x00\x00\x00"
        assert sig.data() == data

    @pytest.mark.parametrize(
        "bitmap", [b"", b"\x00", b"\x80\x00\x00\x00\x00", b"\xc0"], ids=["empty", "none", "5", "2"]
    )
    def test_constructor_rejects_bad_bitmap(self, ed_keys, bitmap):
        with pytest.raises(InvalidSignatureError):
            MultiKeySignature([self._ed_sig(ed_keys[0])], bitmap)

    def test_deserialize_rejects_malformed(self, ed_keys):
        any_sig = _bcs(AnySignature(self._ed_sig(ed_keys[0])))
        good = b"\x01" + any_sig + b"\x01\x80"
        assert MultiKeySignature.from_bytes(good).indices() == [0]
        cases = {
            "trailing": (good + b"\x00", BcsDeserializationError),
            "count mismatch": (b"\x01" + any_sig + b"\x01\xc0", InvalidSignatureError),
            "zero sigs": (b"\x00\x01\x00", InvalidSignatureError),
            "33 sigs": (_uleb(33) + any_sig * 33 + b"\x05" + b"\xff" * 5, InvalidSignatureError),
            "bitmap len 0": (b"\x01" + any_sig + b"\x00", InvalidSignatureError),
            "bitmap len 5": (
                b"\x01" + any_sig + b"\x05" + b"\x80" + b"\x00" * 4,
                InvalidSignatureError,
            ),
            "non-canonical sig count": (
                b"\x81\x00" + any_sig + b"\x01\x80",
                BcsDeserializationError,
            ),
            "non-canonical sig len": (
                b"\x01\x00\xc0\x00" + any_sig[2:] + b"\x01\x80",
                BcsDeserializationError,
            ),
            "non-canonical bitmap len": (
                b"\x01" + any_sig + b"\x81\x00\x80",
                BcsDeserializationError,
            ),
            "short ed25519 sig": (
                b"\x01\x00\x3f" + b"\x00" * 63 + b"\x01\x80",
                InvalidSignatureError,
            ),
            "short slh sig": (b"\x01\x04\x01\x00\x01\x80", InvalidSignatureError),
            "unknown variant": (b"\x01\x09" + any_sig[1:] + b"\x01\x80", InvalidSignatureError),
            "truncated bitmap": (b"\x01" + any_sig + b"\x02\x80", BcsDeserializationError),
        }
        for name, (data, exc) in cases.items():
            with pytest.raises(exc):
                MultiKeySignature.from_bytes(data)
                pytest.fail(name)


# --- MultiKeyPublicKey.verify / MultiKeyAuthenticator ---


class TestVerifyAndAuthenticator:
    def test_verify_mixed(self, mixed):
        keys, mk = mixed
        for indices in ([0, 1], [0, 2], [1, 2], [0, 1, 2]):
            sig = MultiKeySignature.from_indexed([(i, keys[i].sign(MSG)) for i in indices], 3)
            assert mk.verify(MSG, sig)
            assert not mk.verify(b"other", sig)
            auth = MultiKeyAuthenticator(mk, sig)
            assert auth.verify(MSG)
            account_auth = AccountAuthenticator(auth)
            assert account_auth.variant == AccountAuthenticator.MULTI_KEY
            data = _bcs(account_auth)
            assert data[0] == 3
            assert data[1:] == _bcs(mk) + _bcs(sig)
            assert AccountAuthenticator.deserialize(Deserializer(data)) == account_auth

    def test_verify_rejects_wrong_types_and_swapped_signatures(self, mixed, ed_keys):
        keys, mk = mixed
        s0, s1 = keys[0].sign(MSG), keys[1].sign(MSG)
        assert not mk.verify(MSG, s0)  # not a MultiKeySignature
        # Signature from a key outside the set at index 0.
        bad = MultiKeySignature.from_indexed([(0, ed_keys[1].sign(MSG)), (1, s1)], 3)
        assert not mk.verify(MSG, bad)
        assert not MultiKeyAuthenticator(mk, bad).verify(MSG)

    def test_insufficient_signatures(self, mixed):
        keys, mk = mixed
        sig = MultiKeySignature.from_indexed([(0, keys[0].sign(MSG))], 3)
        assert not mk.verify(MSG, sig)
        with pytest.raises(InvalidSignatureError):
            MultiKeyAuthenticator(mk, sig)

    def test_index_beyond_key_count(self, ed_keys):
        mk = MultiKeyPublicKey([k.public_key() for k in ed_keys[:2]], 1)
        # Bit 2 is set but there are only two keys.
        sig = MultiKeySignature([ed_keys[0].sign(MSG)], b"\x20")
        assert not mk.verify(MSG, sig)
        with pytest.raises(InvalidSignatureError):
            MultiKeyAuthenticator(mk, sig)
        data = b"\x03" + _bcs(mk) + _bcs(sig)
        with pytest.raises(InvalidSignatureError):
            AccountAuthenticator.deserialize(Deserializer(data))

    def test_scheme_mismatch(self, mixed):
        keys, mk = mixed
        # Ed25519 signature placed at the SLH-DSA index.
        sig = MultiKeySignature.from_indexed([(0, keys[0].sign(MSG)), (2, keys[0].sign(MSG))], 3)
        assert not mk.verify(MSG, sig)
        with pytest.raises(InvalidSignatureError):
            MultiKeyAuthenticator(mk, sig)

    def test_type_checks(self, mixed):
        keys, mk = mixed
        sig = MultiKeySignature.from_indexed([(0, keys[0].sign(MSG)), (1, keys[1].sign(MSG))], 3)
        with pytest.raises(TypeError):
            MultiKeyAuthenticator(keys[0].public_key(), sig)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            MultiKeyAuthenticator(mk, keys[0].sign(MSG))  # type: ignore[arg-type]
        auth = MultiKeyAuthenticator(mk, sig)
        assert auth == MultiKeyAuthenticator(mk, sig)
        assert auth.__eq__(object()) is NotImplemented


# --- Simulation and size limits ---


class TestSimulationAndSize:
    def test_simulation_signature_sizes(self, mixed):
        keys, mk = mixed
        sizes = [len(simulation_signature(pk).data()) for pk in mk.public_keys]
        assert sizes == [64, 64, SlhDsaSha2128sSignature.LENGTH]
        assert all(b == 0 for b in simulation_signature(mk.public_keys[2]).data())

    def test_simulation_signature_rejects_unknown_variant(self, mixed):
        _, mk = mixed
        pk = AnyPublicKey(mk.public_keys[0])
        pk._variant = 2  # Secp256r1: reserved, not implemented here
        with pytest.raises(InvalidKeyError, match="Unsupported AnyPublicKey variant"):
            simulation_signature(pk)

    def test_size_lower_bound_multi_byte_uleb128(self):
        # Signer counts and bitmap lengths fit in one byte today; the helper
        # must still size multi-byte ULEB128 values correctly.
        from aptos_sdk_v2.crypto.multi_key import _uleb128_len

        assert [_uleb128_len(v) for v in (0, 127, 128, 7856, 16384, 2**21)] == [
            1,
            1,
            2,
            2,
            3,
            4,
        ]

    def test_public_key_simulation_prefers_non_slh(self, mixed):
        keys, mk = mixed
        sig = mk.simulation_signature()
        assert sig.indices() == [0, 1]
        sig = mk.simulation_signature([0, 2])
        assert len(sig.signatures[1].data()) == SlhDsaSha2128sSignature.LENGTH
        with pytest.raises(InvalidSignatureError):
            mk.simulation_signature([0, 3])

    def test_raw_transaction_sign_simulated_multi_key(self, mixed):
        keys, mk = mixed
        auth = _raw(mk.account_address()).sign_simulated(mk)
        assert auth.variant == AccountAuthenticator.MULTI_KEY
        assert auth.authenticator.signature.indices() == [0, 1]

    def test_slh_dsa_simulation_size(self, slh_key):
        mk = MultiKeyPublicKey([slh_key.public_key()], 1)
        auth = _raw(mk.account_address()).sign_simulated(mk)
        assert len(auth.authenticator.signature.signatures[0].data()) == 7856

    def test_eight_slh_signatures_fit_nine_do_not(self):
        pks = [SlhDsaSha2128sPublicKey(bytes([i]) * 32) for i in range(10)]
        mk = MultiKeyPublicKey(pks, 1)
        assert signed_transaction_size_lower_bound(mk, range(8)) <= MAX_TRANSACTION_SIZE_IN_BYTES
        ensure_fits_max_transaction_size(mk, list(range(8)))
        assert signed_transaction_size_lower_bound(mk, range(9)) > MAX_TRANSACTION_SIZE_IN_BYTES
        with pytest.raises(TransactionTooLargeError) as info:
            ensure_fits_max_transaction_size(mk, list(range(9)))
        assert info.value.max_size == 64 * 1024
        assert "9 SLH-DSA-SHA2-128s" in str(info.value)

    def test_lower_bound_matches_real_minimal_transaction(self, mixed):
        keys, mk = mixed
        account = MultiKeyAccount.from_private_keys(keys, 2)
        raw = _raw(account.address)
        signed = SignedTransaction(raw, account.sign_simulated([0, 2]))
        payload_body = len(_bcs(raw.payload)) - 1
        bound = signed_transaction_size_lower_bound(mk, [0, 2])
        assert len(signed.to_bytes()) == bound + payload_body

    def test_account_that_can_never_sign_is_rejected(self, ed_keys):
        slh = [SlhDsaSha2128sPublicKey(bytes([i]) * 32) for i in range(9)]
        with pytest.raises(InvalidKeyError, match="can never sign"):
            MultiKeyAccount(MultiKeyPublicKey(slh, 9), [])
        # One non-SLH key makes an 8-SLH signer set possible.
        mk = MultiKeyPublicKey([ed_keys[0].public_key(), *slh], 9)
        account = MultiKeyAccount(mk, [ed_keys[0]])
        assert account.signer_indices == [0]
        assert not account.can_sign()
        # Without enough held keys, simulation falls back to the public-key pick.
        assert account.sign_simulated().authenticator.signature.indices() == list(range(9))

    def test_sign_with_too_many_slh_fails_before_signing(self, ed_keys, monkeypatch):
        slh_keys = [SlhDsaSha2128sPrivateKey(bytes([i]) * 48) for i in range(9)]
        account = MultiKeyAccount.from_private_keys([ed_keys[0], *slh_keys], 9)

        def _no_signing(self, data):
            raise AssertionError("signing must not start")

        monkeypatch.setattr(SlhDsaSha2128sPrivateKey, "sign", _no_signing)
        with pytest.raises(TransactionTooLargeError):
            account.sign_with(MSG, list(range(1, 10)))
        assert account.default_indices() == list(range(9))


# --- MultiKeyAccount ---


class TestMultiKeyAccount:
    def test_mixed_account_signs_transactions(self, mixed):
        keys, mk = mixed
        account = MultiKeyAccount.from_private_keys(keys, 2)
        assert account.public_key == mk
        assert account.address == mk.account_address()
        assert account.signer_indices == [0, 1, 2]
        assert account.can_sign()
        assert account.signatures_required == 2
        assert account.default_indices() == [0, 1]  # non-SLH keys preferred
        assert "2-of-3" in repr(account)

        raw = _raw(account.address)
        auth = account.sign_transaction(raw)
        assert auth.authenticator.signature.indices() == [0, 1]
        signed = SignedTransaction(raw, auth)
        assert signed.authenticator.variant == Authenticator.SINGLE_SENDER
        assert signed.verify()
        restored = SignedTransaction.deserialize(Deserializer(signed.to_bytes()))
        assert restored == signed
        assert restored.verify()

        # Explicit signer choice, including the SLH-DSA key.
        auth = account.sign_transaction(raw, indices=[2, 0])
        assert auth.authenticator.signature.indices() == [0, 2]
        assert SignedTransaction(raw, auth).verify()
        sig = account.sign_with(MSG, [1, 2])
        assert account.verify(MSG, sig)
        assert account.verify(MSG, account.sign(MSG))

    def test_subset_of_signers_and_accounts(self, mixed):
        keys, mk = mixed
        account = MultiKeyAccount(mk, [Account.from_private_key(keys[2]), keys[1]])
        assert account.signer_indices == [1, 2]
        assert account.default_indices() == [1, 2]
        assert account.verify(MSG, account.sign(MSG))
        with pytest.raises(InvalidKeyError):
            account.sign_with(MSG, [0, 1])  # index 0 not held

        only_one = MultiKeyAccount(mk, [keys[0]])
        assert not only_one.can_sign()
        with pytest.raises(InvalidKeyError):
            only_one.sign(MSG)

    def test_address_override(self, mixed):
        keys, mk = mixed
        rotated = AccountAddress.from_str("0x" + "ab" * 32)
        account = MultiKeyAccount(mk, keys, address=rotated)
        assert account.address == rotated

    def test_invalid_signers(self, mixed, ed_keys):
        keys, mk = mixed
        with pytest.raises(InvalidKeyError):
            MultiKeyAccount(mk, [ed_keys[1]])  # not a member
        with pytest.raises(InvalidKeyError):
            MultiKeyAccount(mk, [keys[0], keys[0]])
        with pytest.raises(TypeError):
            MultiKeyAccount(mk, [keys[0].public_key()])  # type: ignore[list-item]
        with pytest.raises(TypeError):
            MultiKeyAccount(keys[0].public_key(), keys)  # type: ignore[arg-type]
        account = MultiKeyAccount(mk, keys)
        with pytest.raises(InvalidKeyError):
            account.sign_with(MSG, [0])  # below threshold
        with pytest.raises(InvalidKeyError):
            account.sign_with(MSG, [0, 0])

    def test_from_public_keys_and_signers(self, mixed):
        keys, mk = mixed
        account = MultiKeyAccount.from_public_keys_and_signers(
            [k.public_key() for k in keys], 2, [keys[0], keys[1]]
        )
        assert account.public_key == mk

    def test_fee_payer_and_multi_agent(self, mixed, ed_keys):
        keys, _ = mixed
        multi = MultiKeyAccount.from_private_keys(keys, 2)
        other = Account.from_private_key(ed_keys[2])

        # MultiKey sender, Ed25519 fee payer.
        raw = _raw(multi.address)
        fp = FeePayerRawTransaction(raw, [], other.address)
        signed = SignedTransaction(
            raw,
            Authenticator(
                FeePayerAuthenticator(
                    multi.sign_transaction(fp), [], (other.address, other.sign_transaction(fp))
                )
            ),
        )
        assert signed.verify()
        assert SignedTransaction.deserialize(Deserializer(signed.to_bytes())) == signed

        # Ed25519 sender, MultiKey fee payer.
        raw = _raw(other.address)
        fp = FeePayerRawTransaction(raw, [], multi.address)
        signed = SignedTransaction(
            raw,
            Authenticator(
                FeePayerAuthenticator(
                    other.sign_transaction(fp), [], (multi.address, multi.sign_transaction(fp))
                )
            ),
        )
        assert signed.verify()

        # MultiKey secondary signer.
        ma = MultiAgentRawTransaction(raw, [multi.address])
        signed = SignedTransaction(
            raw,
            Authenticator(
                MultiAgentAuthenticator(
                    other.sign_transaction(ma), [(multi.address, multi.sign_transaction(ma))]
                )
            ),
        )
        assert signed.verify()

    def test_sign_simulated_sizes(self, mixed):
        keys, _ = mixed
        account = MultiKeyAccount.from_private_keys(keys, 2)
        raw = _raw(account.address)
        sim = account.sign_simulated()
        real = account.sign_transaction(raw)
        assert len(_bcs(sim)) == len(_bcs(real))
        sim_slh = account.sign_simulated([1, 2])
        real_slh = account.sign_transaction(raw, [1, 2])
        assert len(_bcs(sim_slh)) == len(_bcs(real_slh))
        assert not SignedTransaction(raw, sim_slh).verify()


class TestMlDsa44MultiKey:
    def test_ml_dsa_44_17_vs_18_key_cap(self):
        # 17-of-17 ML-DSA-44 fits under 64 KiB (lower bound 63,621 B <= 65,536 B).
        pks_17 = [MlDsa44PublicKey(bytes([i]) * MlDsa44PublicKey.LENGTH) for i in range(17)]
        mk_17 = MultiKeyPublicKey(pks_17, 17)
        bound_17 = signed_transaction_size_lower_bound(mk_17, list(range(17)))
        assert bound_17 == 63621
        assert bound_17 <= MAX_TRANSACTION_SIZE_IN_BYTES
        ensure_fits_max_transaction_size(mk_17, list(range(17)))

        # 17-of-18 ML-DSA-44 still fits (lower bound 64,936 B <= 65,536 B).
        pks_18 = [*pks_17, MlDsa44PublicKey(bytes([17]) * MlDsa44PublicKey.LENGTH)]
        mk_17_of_18 = MultiKeyPublicKey(pks_18, 17)
        bound_17_of_18 = signed_transaction_size_lower_bound(mk_17_of_18, list(range(17)))
        assert bound_17_of_18 == 64936
        assert bound_17_of_18 <= MAX_TRANSACTION_SIZE_IN_BYTES
        ensure_fits_max_transaction_size(mk_17_of_18, list(range(17)))

        # 18-of-18 ML-DSA-44 exceeds 64 KiB (lower bound 67,359 B > 65,536 B).
        mk_18 = MultiKeyPublicKey(pks_18, 18)
        bound_18 = signed_transaction_size_lower_bound(mk_18, list(range(18)))
        assert bound_18 == 67359
        assert bound_18 > MAX_TRANSACTION_SIZE_IN_BYTES
        with pytest.raises(TransactionTooLargeError, match="18 ML-DSA-44"):
            ensure_fits_max_transaction_size(mk_18, list(range(18)))
        with pytest.raises(InvalidKeyError, match="18 ML-DSA-44"):
            MultiKeyAccount(mk_18, [])

        # Mixed ML-DSA-44 + SLH-DSA exceeding cap reports both counts.
        slh_pks = [SlhDsaSha2128sPublicKey(bytes([i]) * 32) for i in range(8)]
        mk_mixed_over = MultiKeyPublicKey([*slh_pks, pks_17[0]], 9)
        with pytest.raises(TransactionTooLargeError, match="1 ML-DSA-44, 8 SLH-DSA-SHA2-128s"):
            ensure_fits_max_transaction_size(mk_mixed_over, list(range(9)))

    def test_mixed_four_scheme_preference_simulation_and_signing(self):
        slh = SlhDsaSha2128sPrivateKey(bytes(range(48)))
        mldsa = MlDsa44PrivateKey(bytes(range(32)))
        ed = Ed25519PrivateKey.generate()
        secp = Secp256k1PrivateKey.generate()
        # Order keys largest-first so preference ordering is non-trivial:
        # 0: SLH-DSA (7856 B), 1: ML-DSA-44 (2420 B), 2: Ed25519 (64 B), 3: Secp256k1 (64 B)
        keys = [slh, mldsa, ed, secp]
        mk = MultiKeyPublicKey([k.public_key() for k in keys], 3)

        # Prefers Ed25519 (2), Secp256k1 (3), and ML-DSA-44 (1) over SLH-DSA (0).
        assert preferred_signer_indices(mk, range(4)) == [1, 2, 3]
        assert len(simulation_signature(mk.public_keys[1]).data()) == MlDsa44Signature.LENGTH
        assert simulation_signature(mk.public_keys[1]).data() == b"\x00" * MlDsa44Signature.LENGTH

        account = MultiKeyAccount.from_private_keys(keys, 3)
        assert account.default_indices() == [1, 2, 3]
        raw = _raw(account.address)
        sim = account.sign_simulated()
        real = account.sign_transaction(raw)
        assert len(_bcs(sim)) == len(_bcs(real))
        assert SignedTransaction(raw, real).verify()
        assert not SignedTransaction(raw, sim).verify()

        # Scheme mismatch at ML-DSA-44 index is rejected.
        bad = MultiKeySignature.from_indexed(
            [(1, ed.sign(MSG)), (2, ed.sign(MSG)), (3, secp.sign(MSG))], 4
        )
        assert not mk.verify(MSG, bad)
        with pytest.raises(InvalidSignatureError):
            MultiKeyAuthenticator(mk, bad)


class TestTransactionApi:
    async def test_sign_accepts_multi_key_account(self, mixed):
        from aptos_sdk_v2.api.http_client import HttpClient
        from aptos_sdk_v2.api.transaction_api import TransactionApi
        from aptos_sdk_v2.config import AptosConfig

        keys, _ = mixed
        account = MultiKeyAccount.from_private_keys(keys, 2)
        config = AptosConfig()
        client = HttpClient(config)
        try:
            signed = TransactionApi(config, client).sign(_raw(account.address), account)
        finally:
            await client.close()
        assert signed.authenticator.authenticator.sender.variant == AccountAuthenticator.MULTI_KEY
        assert signed.verify()
