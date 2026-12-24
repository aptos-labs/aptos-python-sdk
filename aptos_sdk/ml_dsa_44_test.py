# Copyright © Aptos Foundation
# SPDX-License-Identifier: Apache-2.0

"""
Unit tests for v1 ML-DSA-44 (FIPS 204) support: keys, AIP-80, BCS wire encoding,
signed-transaction vectors, BIP-32/SLIP-0010 HD derivation, MultiKey 64 KiB cap,
simulation, OpenSSL backend guard, and v1/v2 parity.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from cryptography.exceptions import UnsupportedAlgorithm

from . import (
    asymmetric_crypto_wrapper,
    ed25519,
    ml_dsa_44,
    secp256k1_ecdsa,
    slh_dsa_sha2_128s,
)
from .account import (
    MAX_TRANSACTION_SIZE_IN_BYTES,
    Account,
    MultiKeyAccount,
    _ensure_fits_max_transaction_size,
    _preferred_signer_indices,
    _signed_transaction_size_lower_bound,
    _simulation_signature,
)
from .account_address import AccountAddress
from .authenticator import (
    AccountAuthenticator,
    Authenticator,
    FeePayerAuthenticator,
    MultiKeyAuthenticator,
    SingleKeyAuthenticator,
    SingleSenderAuthenticator,
)
from .bcs import Deserializer, Serializer
from .errors import InvalidKeyError, InvalidSignatureError, TransactionTooLargeError
from .transactions import (
    EntryFunction,
    FeePayerRawTransaction,
    RawTransaction,
    SignedTransaction,
    TransactionArgument,
    TransactionPayload,
)
from .v2.account import Account as V2Account
from .v2.crypto import MlDsa44PrivateKey as V2MlDsa44PrivateKey
from .v2.crypto import MlDsa44Signature as V2MlDsa44Signature

FIXTURES_DIR = Path(__file__).resolve().parent.parent / "v2" / "tests" / "fixtures"
CRYPTO_VECTORS: dict[str, Any] = json.loads((FIXTURES_DIR / "ml_dsa_44_vectors.json").read_text())
TXN_VECTORS: dict[str, Any] = json.loads(
    (FIXTURES_DIR / "ml_dsa_44_signed_txn_vectors.json").read_text()
)

MNEMONIC_VECTORS = [
    (
        "shoot island position soft burden budget tooth cruel issue economy destroy above",
        "m/44'/637'/0'/0'/0'",
        "2454d3a649286787b769583573cc7f309b18434f8766ce73496f252cb4fbd29f",
        "f89ca2792432a15e84c85c5b54207a0e539ab04a9101689988ad485d48ec884a",
        "897b5d661be224fdd6f44292d2220a57cad8802fdf0c778cd3278fd07ec42ef6",
        "0x615700dfe38d7d9d81e8a7e812039a33fcbd5348d09c6bbcda4459c68d74764a",
    ),
    (
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "m/44'/637'/0'/0'/0'",
        "404486de6ad340c90f048b8d6fcf6ba9745acfde5fb36e02217ccbbd39341903",
        "ed70463421cfd235a6bad1338a64de1dc45c8d0d68da053a3f6a7490c659a1c7",
        "d31b349ee9647fc47991a3419f08043420dfbf3b4c8214c8190d26db589f341c",
        "0x61077e18ad8425a66da02390aaba0ad8e45e557c7b62c3819cac395c75f5ac47",
    ),
    (
        "shoot island position soft burden budget tooth cruel issue economy destroy above",
        "m/44'/637'/1'/0'/0'",
        "ee1b24bc3da63f79e522f792419fcebd2a236a0c88e4800e197ef2c1a24d2666",
        "fe94622a7c13625520ecdd1d3f1465b0dd54ac32cac152f99e9a0722aacbe665",
        "4c8df1075010d9aec0c86993863fb0c2086c20f6623d0cb82db29d8386fe5d91",
        "0x21b683818bf0dd39444ed9155643026c960c9ff334c3bc55e86a55be61937dac",
    ),
]

SLIP_0010_SEED = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
SLIP_0010_VECTORS = [
    ("m", "ac756033129f91856e7e6c5d02a250082b4bc06ca9c1fc0cbd2a4daf4b355c41"),
    ("m/0'", "6d00b54eedfac86da354a5573b962bffe5bd03ff5fcf08b1d1fca2f86a515902"),
    ("m/0'/1'", "d64f0f29c286773b984229e6b03e4485eea1b16ff4aaa9caedeab673028ca934"),
    ("m/0'/1'/2'", "873dd58e4fd6dbe62cf9ac035d6f721d441c6b83c9402d9aa0d3e3327e631fa3"),
    ("m/0'/1'/2'/2'", "592f13d4784e1065b2e8e14086e89f0e8ce296656be2f6d0b61ff6bb28bfdcd1"),
    (
        "m/0'/1'/2'/2'/1000000000'",
        "17f5ffd1d7d7bbd29e75401709f1628b2af6f269682350ed76fc3106a646b9e0",
    ),
]


def _bcs(value: Any) -> str:
    ser = Serializer()
    value.serialize(ser)
    return ser.output().hex()


def _payload(txn: dict[str, Any]) -> TransactionPayload:
    p = txn["payload"]
    module, function = p["function"].rsplit("::", 1)
    return TransactionPayload(
        EntryFunction.natural(
            module,
            function,
            [],
            [
                TransactionArgument(
                    AccountAddress.from_str_relaxed(p["args"]["recipient"]), Serializer.struct
                ),
                TransactionArgument(p["args"]["amount_u64"], Serializer.u64),
            ],
        )
    )


def _raw_txn(txn: dict[str, Any]) -> RawTransaction:
    return RawTransaction(
        sender=AccountAddress.from_str(txn["sender"]),
        sequence_number=txn["sequence_number"],
        payload=_payload(txn),
        max_gas_amount=txn["max_gas_amount"],
        gas_unit_price=txn["gas_unit_price"],
        expiration_timestamps_secs=txn["expiration_timestamp_secs"],
        chain_id=txn["chain_id"],
    )


class TestMlDsa44Crypto(unittest.TestCase):
    def test_seed_and_signature_vectors(self):
        seed_vec = CRYPTO_VECTORS["seed_vector"]
        sig_vec = CRYPTO_VECTORS["signature_vector"]

        sk = ml_dsa_44.PrivateKey.from_str(seed_vec["aip80_private_key"], strict=True)
        self.assertEqual(sk.hex(), "0x" + seed_vec["seed_hex"])
        self.assertEqual(sk.aip80(), seed_vec["aip80_private_key"])
        self.assertEqual(ml_dsa_44.PrivateKey.from_hex(bytes.fromhex(seed_vec["seed_hex"])), sk)
        self.assertEqual(str(sk), "ml_dsa_44.PrivateKey(<redacted>)")
        self.assertEqual(repr(sk), "ml_dsa_44.PrivateKey(<redacted>)")

        pk = sk.public_key()
        self.assertEqual(len(pk.to_crypto_bytes()), 1312)
        self.assertEqual(pk.to_crypto_bytes().hex(), seed_vec["public_key_hex"])
        self.assertEqual(pk.aip80(), f"ml-dsa-44-pub-0x{seed_vec['public_key_hex']}")
        self.assertEqual(ml_dsa_44.PublicKey.from_str(pk.aip80()), pk)
        self.assertEqual(ml_dsa_44.PublicKey.from_str(str(pk)), pk)
        self.assertEqual(hash(pk), hash(ml_dsa_44.PublicKey(pk.to_crypto_bytes())))
        self.assertIn("ml_dsa_44.PublicKey(", repr(pk))

        msg = bytes.fromhex(sig_vec["message_hex"])
        det_sig = ml_dsa_44.Signature.from_str(sig_vec["deterministic_signature_hex"])
        self.assertEqual(len(det_sig.data()), 2420)
        self.assertEqual(
            det_sig.aip80(), f"ml-dsa-44-sig-0x{sig_vec['deterministic_signature_hex']}"
        )
        self.assertEqual(ml_dsa_44.Signature.from_str(det_sig.aip80()), det_sig)
        self.assertEqual(hash(det_sig), hash(ml_dsa_44.Signature(det_sig.data())))
        self.assertIn("ml_dsa_44.Signature(", repr(det_sig))

        self.assertTrue(pk.verify(msg, det_sig))
        self.assertTrue(asymmetric_crypto_wrapper.PublicKey(pk).verify(msg, det_sig))
        self.assertTrue(
            asymmetric_crypto_wrapper.PublicKey(pk).verify(
                msg, asymmetric_crypto_wrapper.Signature(det_sig)
            )
        )

        # Negative verification checks.
        self.assertFalse(pk.verify(b"other", det_sig))
        flipped = bytearray(det_sig.data())
        flipped[0] ^= 0x01
        self.assertFalse(pk.verify(msg, ml_dsa_44.Signature(bytes(flipped))))
        self.assertFalse(pk.verify(msg, ml_dsa_44.Signature(b"\x00" * 2420)))
        self.assertFalse(pk.verify(msg, ed25519.PrivateKey.random().sign(msg)))

    def test_hedged_signing_and_random(self):
        sk = ml_dsa_44.PrivateKey.random()
        pk = sk.public_key()
        sig1 = sk.sign(b"hello aptos")
        sig2 = sk.sign(b"hello aptos")
        self.assertNotEqual(sig1, sig2)
        self.assertTrue(pk.verify(b"hello aptos", sig1))
        self.assertTrue(pk.verify(b"hello aptos", sig2))
        self.assertEqual(sk.__eq__(object()), NotImplemented)
        self.assertEqual(pk.__eq__(object()), NotImplemented)
        self.assertEqual(sig1.__eq__(object()), NotImplemented)

    def test_strict_validation(self):
        raw_hex = "00" * 32
        for bad_len in (0, 31, 33, 64, 2560):
            with self.assertRaises(InvalidKeyError):
                ml_dsa_44.PrivateKey(b"\x00" * bad_len)
        with self.assertRaises(InvalidKeyError):
            ml_dsa_44.PrivateKey("not-bytes")  # type: ignore[arg-type]
        with self.assertRaises(InvalidKeyError):
            ml_dsa_44.PrivateKey.from_hex(b"\x00" * 32, strict=True)
        with self.assertRaises(TypeError):
            ml_dsa_44.PrivateKey.from_hex(123, strict=True)  # type: ignore[arg-type]
        for bad_strict in (
            f"0x{raw_hex}",
            raw_hex,
            f"ed25519-priv-0x{raw_hex}",
            f"ml-dsa-44-priv-{raw_hex}",
            f"ml-dsa-44-priv-0X{raw_hex}",
            f"ml-dsa-44-priv- 0x{raw_hex}",
            f"ml-dsa-44-priv-0x{raw_hex} ",
        ):
            with self.assertRaises(InvalidKeyError):
                ml_dsa_44.PrivateKey.from_str(bad_strict, strict=True)
            with self.assertRaises(InvalidKeyError):
                ml_dsa_44.PrivateKey.from_hex(bad_strict, strict=True)
        # Non-strict mode still accepts prefix without 0x.
        self.assertEqual(
            ml_dsa_44.PrivateKey.from_str(f"ml-dsa-44-priv-{raw_hex}", strict=False),
            ml_dsa_44.PrivateKey(b"\x00" * 32),
        )

        for bad_len in (0, 32, 1311, 1313):
            with self.assertRaises(InvalidKeyError):
                ml_dsa_44.PublicKey(b"\x00" * bad_len)
        with self.assertRaises(InvalidKeyError):
            ml_dsa_44.PublicKey.from_str(123)  # type: ignore[arg-type]
        with self.assertRaises(InvalidKeyError):
            ml_dsa_44.PublicKey.from_str("zz" * 1312)

        for bad_len in (0, 64, 2419, 2421):
            with self.assertRaises(InvalidSignatureError):
                ml_dsa_44.Signature(b"\x00" * bad_len)
        with self.assertRaises(InvalidSignatureError):
            ml_dsa_44.Signature.from_str("zz" * 2420)

    def test_bcs_and_wrapper_variants(self):
        sk = ml_dsa_44.PrivateKey.from_str(
            CRYPTO_VECTORS["seed_vector"]["aip80_private_key"], strict=True
        )
        pk = sk.public_key()
        sig = ml_dsa_44.Signature.from_str(
            CRYPTO_VECTORS["signature_vector"]["deterministic_signature_hex"]
        )

        # Private key: 0x20 || 32B
        sk_bcs = bytes.fromhex(_bcs(sk))
        self.assertEqual(len(sk_bcs), 33)
        self.assertEqual(sk_bcs[:1], b"\x20")
        self.assertEqual(ml_dsa_44.PrivateKey.deserialize(Deserializer(sk_bcs)), sk)

        # AnyPublicKey: 0x06 || 0xa0 0x0a || 1312B
        any_pk = asymmetric_crypto_wrapper.PublicKey(pk)
        self.assertEqual(any_pk.variant, 6)
        any_pk_bcs = any_pk.to_crypto_bytes()
        self.assertEqual(len(any_pk_bcs), 1315)
        self.assertEqual(any_pk_bcs[:3], b"\x06\xa0\x0a")
        self.assertEqual(
            asymmetric_crypto_wrapper.PublicKey.deserialize(Deserializer(any_pk_bcs)), any_pk
        )

        # AnySignature: 0x05 || 0xf4 0x12 || 2420B
        any_sig = asymmetric_crypto_wrapper.Signature(sig)
        self.assertEqual(any_sig.variant, 5)
        any_sig_bcs = bytes.fromhex(_bcs(any_sig))
        self.assertEqual(len(any_sig_bcs), 2423)
        self.assertEqual(any_sig_bcs[:3], b"\x05\xf4\x12")
        self.assertEqual(
            asymmetric_crypto_wrapper.Signature.deserialize(Deserializer(any_sig_bcs)), any_sig
        )


class TestMlDsa44AccountAndSignedTxnVectors(unittest.TestCase):
    def setUp(self):
        self.ml_account = Account.load_key(TXN_VECTORS["keys"]["ml_dsa_aip80_private_key"])
        self.ed_account = Account.from_private_key(
            ed25519.PrivateKey.from_str(
                TXN_VECTORS["keys"]["ed25519_private_key_hex"], strict=False
            )
        )
        self.multi_account = MultiKeyAccount.from_private_keys(
            [self.ed_account.private_key, self.ml_account.private_key], 2
        )

    def test_account_helpers_and_persistence(self):
        keys = TXN_VECTORS["keys"]
        self.assertEqual(str(self.ml_account.address()), keys["ml_dsa_address"])
        self.assertEqual(str(self.multi_account.address()), keys["multi_key_address"])

        generated = Account.generate_ml_dsa_44()
        self.assertIsInstance(generated.private_key, ml_dsa_44.PrivateKey)
        sig = generated.sign(b"hello")
        self.assertTrue(generated.public_key().verify(b"hello", sig))

        fd, path = tempfile.mkstemp()
        os.close(fd)
        try:
            generated.store(path)
            loaded = Account.load(path)
            self.assertEqual(loaded, generated)
        finally:
            os.unlink(path)

    def test_single_sender_vector_and_simulation(self):
        case = TXN_VECTORS["single_sender"]
        raw = _raw_txn(case["transaction"])
        self.assertEqual(_bcs(raw), case["raw_txn_bcs_hex"])
        self.assertEqual(raw.keyed().hex(), case["signing_message_hex"])

        # Simulation produces 2,420 zero bytes.
        sim_auth = self.ml_account.sign_simulated_transaction(raw)
        self.assertEqual(sim_auth.variant, AccountAuthenticator.SINGLE_KEY)
        self.assertEqual(sim_auth.authenticator.signature.variant, 5)
        self.assertEqual(sim_auth.authenticator.signature.signature.data(), b"\x00" * 2420)

        # Fresh hedged signature verifies cleanly.
        auth = self.ml_account.sign_transaction(raw)
        vector_pk = ml_dsa_44.PublicKey.from_str(TXN_VECTORS["keys"]["ml_dsa_public_key_hex"])
        self.assertTrue(vector_pk.verify(raw.keyed(), auth.authenticator.signature.signature))

        # Vector signature produces exact BCS and committed hash.
        vector_sig = ml_dsa_44.Signature.from_str(case["sender_signature_hex"])
        self.assertTrue(vector_pk.verify(raw.keyed(), vector_sig))
        account_auth = AccountAuthenticator(
            SingleKeyAuthenticator(self.ml_account.public_key(), vector_sig)
        )
        self.assertEqual(_bcs(account_auth), case["account_authenticator_bcs_hex"])
        signed = SignedTransaction(raw, Authenticator(SingleSenderAuthenticator(account_auth)))
        self.assertEqual(_bcs(signed), case["signed_txn_bcs_hex"])
        self.assertEqual(signed.hash(), case["committed_hash_hex"])
        self.assertEqual(
            SignedTransaction.deserialize(Deserializer(bytes.fromhex(case["signed_txn_bcs_hex"]))),
            signed,
        )

    def test_fee_payer_vector(self):
        case = TXN_VECTORS["fee_payer"]
        raw = _raw_txn(case["transaction"])
        fp_txn = FeePayerRawTransaction(raw, [], self.ed_account.address())
        self.assertEqual(fp_txn.keyed().hex(), case["signing_message_hex"])

        fee_payer_auth = self.ed_account.sign_transaction(fp_txn)
        self.assertEqual(_bcs(fee_payer_auth), case["fee_payer_authenticator_bcs_hex"])

        sender_auth = self.ml_account.sign_transaction(fp_txn)
        self.assertTrue(
            self.ml_account.public_key().verify(
                fp_txn.keyed(), sender_auth.authenticator.signature.signature
            )
        )

        vector_sender_auth = AccountAuthenticator(
            SingleKeyAuthenticator(
                self.ml_account.public_key(),
                ml_dsa_44.Signature.from_str(case["sender_signature_hex"]),
            )
        )
        self.assertEqual(_bcs(vector_sender_auth), case["sender_authenticator_bcs_hex"])
        signed = SignedTransaction(
            raw,
            Authenticator(
                FeePayerAuthenticator(
                    vector_sender_auth, [], (self.ed_account.address(), fee_payer_auth)
                )
            ),
        )
        self.assertEqual(_bcs(signed), case["signed_txn_bcs_hex"])
        self.assertEqual(signed.hash(), case["committed_hash_hex"])

    def test_multi_key_vector(self):
        case = TXN_VECTORS["multi_key"]
        multi_key = self.multi_account.public_key()
        self.assertEqual(_bcs(multi_key), case["multi_key_bcs_hex"])
        self.assertEqual(AccountAddress.from_key(multi_key).address.hex(), case["auth_key_hex"])

        raw = _raw_txn(case["transaction"])
        self.assertEqual(_bcs(raw), case["raw_txn_bcs_hex"])
        self.assertEqual(raw.keyed().hex(), case["signing_message_hex"])

        auth = self.multi_account.sign_transaction(raw)
        self.assertTrue(multi_key.verify(raw.keyed(), auth.authenticator.signature))
        self.assertEqual(
            len(_bcs(self.multi_account.sign_simulated_transaction(raw))), len(_bcs(auth))
        )

        vector_sig = asymmetric_crypto_wrapper.MultiSignature(
            [
                (0, ed25519.Signature.from_str(case["ed25519_signature_hex"])),
                (1, ml_dsa_44.Signature.from_str(case["ml_dsa_signature_hex"])),
            ],
            num_keys=len(multi_key.keys),
        )
        self.assertTrue(multi_key.verify(raw.keyed(), vector_sig))
        account_auth = AccountAuthenticator(MultiKeyAuthenticator(multi_key, vector_sig))
        self.assertEqual(_bcs(account_auth), case["account_authenticator_bcs_hex"])
        signed = SignedTransaction(raw, Authenticator(SingleSenderAuthenticator(account_auth)))
        self.assertEqual(_bcs(signed), case["signed_txn_bcs_hex"])
        self.assertEqual(signed.hash(), case["committed_hash_hex"])


class TestMlDsa44HdDerivation(unittest.TestCase):
    def test_mnemonic_vectors(self):
        for mnemonic, path, seed_hex, pk_sha, bcs_sha, addr in MNEMONIC_VECTORS:
            sk = ml_dsa_44.PrivateKey.from_derivation_path(path, mnemonic)
            self.assertEqual(sk.hex(), "0x" + seed_hex)
            pk = sk.public_key()
            self.assertEqual(hashlib.sha256(pk.to_crypto_bytes()).hexdigest(), pk_sha)
            any_pk = asymmetric_crypto_wrapper.PublicKey(pk)
            self.assertEqual(hashlib.sha256(any_pk.to_crypto_bytes()).hexdigest(), bcs_sha)
            acct = Account.from_ml_dsa_44_mnemonic(mnemonic, path)
            self.assertEqual(str(acct.address()), addr)

    def test_slip_0010_raw_seed_vectors(self):
        for path, expected_hex in SLIP_0010_VECTORS:
            sk = ml_dsa_44.PrivateKey.from_derivation_path_inner(path, SLIP_0010_SEED)
            self.assertEqual(sk.hex(), "0x" + expected_hex)

    def test_invalid_mnemonic_and_paths_rejected(self):
        secret_word = "supersecretbadword"
        with self.assertRaises(InvalidKeyError) as ctx:
            ml_dsa_44.PrivateKey.from_derivation_path(
                "m/44'/637'/0'/0'/0'", f"{secret_word} " + " ".join(["abandon"] * 11)
            )
        self.assertNotIn(secret_word, str(ctx.exception))

        for bad_path in (
            "m/44'/637'/0'/0/0",
            "m/44'/60'/0'/0'/0'",
            "m/44'/637'/0'/0'",
            "m/44'/637'/2147483648'/0'/0'",
            "m/44'/637'/٠'/0'/0'",
            "m/44'/637'/00'/0'/0'",
            "m/44'/637'/0'/01'/0'",
            "m/44'/637'/0'/0'/007'",
        ):
            with self.assertRaises(InvalidKeyError):
                ml_dsa_44.PrivateKey.from_derivation_path(bad_path, MNEMONIC_VECTORS[0][0])

        for bad_inner in ("x/0'", "m/", "m/0", "m/2147483648'", "m/00'", "m/0'/01'"):
            with self.assertRaises(InvalidKeyError):
                ml_dsa_44.PrivateKey.from_derivation_path_inner(bad_inner, SLIP_0010_SEED)


class TestMlDsa44MultiKeyCapAndGuard(unittest.TestCase):
    def test_17_vs_18_key_cap_and_mixed_ordering(self):
        pks_17 = [ml_dsa_44.PublicKey(bytes([i]) * 1312) for i in range(17)]
        mk_17 = asymmetric_crypto_wrapper.MultiPublicKey(pks_17, 17)
        bound_17 = _signed_transaction_size_lower_bound(mk_17, list(range(17)))
        self.assertEqual(bound_17, 63621)
        self.assertLessEqual(bound_17, MAX_TRANSACTION_SIZE_IN_BYTES)
        _ensure_fits_max_transaction_size(mk_17, list(range(17)))

        pks_18 = [*pks_17, ml_dsa_44.PublicKey(bytes([17]) * 1312)]
        mk_17_of_18 = asymmetric_crypto_wrapper.MultiPublicKey(pks_18, 17)
        self.assertEqual(_signed_transaction_size_lower_bound(mk_17_of_18, list(range(17))), 64936)
        _ensure_fits_max_transaction_size(mk_17_of_18, list(range(17)))

        mk_18 = asymmetric_crypto_wrapper.MultiPublicKey(pks_18, 18)
        bound_18 = _signed_transaction_size_lower_bound(mk_18, list(range(18)))
        self.assertEqual(bound_18, 67359)
        self.assertGreater(bound_18, MAX_TRANSACTION_SIZE_IN_BYTES)
        with self.assertRaisesRegex(TransactionTooLargeError, "18 ML-DSA-44"):
            _ensure_fits_max_transaction_size(mk_18, list(range(18)))
        with self.assertRaisesRegex(InvalidKeyError, "18 ML-DSA-44"):
            MultiKeyAccount(mk_18, [])

        # Mixed ordering: Ed25519 / Secp256k1 < ML-DSA-44 < SLH-DSA-SHA2-128s
        slh_pk = slh_dsa_sha2_128s.PublicKey(b"\x01" * 32)
        ml_pk = pks_17[0]
        ed_pk = ed25519.PrivateKey.random().public_key()
        secp_pk = secp256k1_ecdsa.PrivateKey.random().public_key()
        mk_mixed = asymmetric_crypto_wrapper.MultiPublicKey([slh_pk, ml_pk, ed_pk, secp_pk], 3)
        self.assertEqual(_preferred_signer_indices(mk_mixed, range(4)), [1, 2, 3])

        # Unknown key variant raises InvalidKeyError in _simulation_signature.
        unknown_pk = mock.Mock(spec=asymmetric_crypto_wrapper.PublicKey)
        unknown_pk.variant = 99
        with self.assertRaisesRegex(InvalidKeyError, "Unsupported public key variant"):
            _simulation_signature(unknown_pk)

    def test_unsupported_openssl_guard(self):
        pk_hex = CRYPTO_VECTORS["seed_vector"]["public_key_hex"]
        sig_hex = CRYPTO_VECTORS["signature_vector"]["deterministic_signature_hex"]
        with mock.patch.object(ml_dsa_44, "is_supported", return_value=False):
            # Key serialization, HD derivation, and address derivation from PK still work.
            sk = ml_dsa_44.PrivateKey.from_str(
                CRYPTO_VECTORS["seed_vector"]["aip80_private_key"], strict=True
            )
            self.assertEqual(
                ml_dsa_44.PrivateKey.deserialize(Deserializer(bytes.fromhex(_bcs(sk)))), sk
            )
            pk = ml_dsa_44.PublicKey.from_str(pk_hex)
            any_pk = asymmetric_crypto_wrapper.PublicKey(pk)
            self.assertEqual(
                str(AccountAddress.from_key(any_pk)), TXN_VECTORS["keys"]["ml_dsa_address"]
            )
            sig = ml_dsa_44.Signature.from_str(sig_hex)

            # Keygen, public key expansion, signing, and verification raise RuntimeError.
            with self.assertRaisesRegex(RuntimeError, "OpenSSL 3.5"):
                ml_dsa_44.PrivateKey.random()
            with self.assertRaisesRegex(RuntimeError, "OpenSSL 3.5"):
                sk.public_key()
            with self.assertRaisesRegex(RuntimeError, "OpenSSL 3.5"):
                sk.sign(b"msg")
            with self.assertRaisesRegex(RuntimeError, "OpenSSL 3.5"):
                pk.verify(b"msg", sig)

            # MultiPublicKey.verify propagates RuntimeError rather than returning False.
            mk = asymmetric_crypto_wrapper.MultiPublicKey([pk], 1)
            msig = asymmetric_crypto_wrapper.MultiSignature([(0, sig)], num_keys=1)
            with self.assertRaisesRegex(RuntimeError, "OpenSSL 3.5"):
                mk.verify(b"msg", msig)

        # UnsupportedAlgorithm from cryptography also converts to clear RuntimeError.
        with mock.patch.object(
            ml_dsa_44.mldsa.MLDSA44PrivateKey,
            "from_seed_bytes",
            side_effect=UnsupportedAlgorithm("no mldsa"),
        ):
            sk = ml_dsa_44.PrivateKey(bytes(range(32)))
            with self.assertRaisesRegex(RuntimeError, "OpenSSL 3.5"):
                sk.public_key()

    def test_v1_v2_parity(self):
        mnemonic, path, _, _, _, expected_addr = MNEMONIC_VECTORS[0]
        v1_acct = Account.from_ml_dsa_44_mnemonic(mnemonic, path)
        v2_acct = V2Account.from_mnemonic(mnemonic, path, ml_dsa_44=True)
        self.assertEqual(str(v1_acct.address()), expected_addr)
        self.assertEqual(str(v2_acct.address), expected_addr)
        self.assertEqual(v1_acct.private_key.hex(), v2_acct.private_key.hex())
        self.assertEqual(
            v1_acct.public_key().to_crypto_bytes(), v2_acct.public_key.to_crypto_bytes()
        )
        # Signatures cross-verify between v1 and v2.
        v1_sig = v1_acct.sign(b"cross-verify")
        self.assertTrue(
            v2_acct.public_key.verify(b"cross-verify", V2MlDsa44Signature(v1_sig.data()))
        )
        v2_sig = v2_acct.sign(b"cross-verify")
        self.assertTrue(
            v1_acct.public_key().verify(b"cross-verify", ml_dsa_44.Signature(v2_sig.data()))
        )
        # AIP-80 roundtrip between v1 and v2.
        self.assertEqual(
            V2MlDsa44PrivateKey.from_str(v1_acct.private_key.aip80(), strict=True).hex(),
            v1_acct.private_key.hex(),
        )


if __name__ == "__main__":
    unittest.main(buffer=True)
