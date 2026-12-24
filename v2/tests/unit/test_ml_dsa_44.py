"""Unit tests for ML-DSA-44 (FIPS 204) cryptography and HD derivation."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from cryptography.exceptions import UnsupportedAlgorithm

from aptos_sdk_v2 import Account
from aptos_sdk_v2.bcs import Deserializer, Serializer
from aptos_sdk_v2.crypto import (
    AuthenticationKey,
    MlDsa44PrivateKey,
    MlDsa44PublicKey,
    MlDsa44Signature,
    derive_ml_dsa_44_private_key,
    generate_mnemonic,
)
from aptos_sdk_v2.crypto import ml_dsa_44 as mldsa_mod
from aptos_sdk_v2.crypto.ed25519 import Ed25519PrivateKey
from aptos_sdk_v2.crypto.single_key import (
    AnyPublicKey,
    AnyPublicKeyVariant,
    AnySignature,
    AnySignatureVariant,
)
from aptos_sdk_v2.errors import InvalidKeyError, InvalidMnemonicError, InvalidSignatureError
from aptos_sdk_v2.transactions import (
    AccountAuthenticator,
    EntryFunction,
    RawTransaction,
    TransactionArgument,
    TransactionPayload,
)
from aptos_sdk_v2.types import AccountAddress

VECTORS_PATH = Path(__file__).resolve().parents[1] / "fixtures" / "ml_dsa_44_vectors.json"
VECTORS: dict[str, Any] = json.loads(VECTORS_PATH.read_text())

# Cross-SDK BIP-32 / SLIP-0010 ML-DSA-44 mnemonic derivation vectors.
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


class TestVectorsAndCrypto:
    def test_seed_and_signature_vectors(self):
        seed_vec = VECTORS["seed_vector"]
        sig_vec = VECTORS["signature_vector"]

        sk = MlDsa44PrivateKey.from_str(seed_vec["aip80_private_key"], strict=True)
        assert sk.hex() == "0x" + seed_vec["seed_hex"]
        assert sk.aip80() == seed_vec["aip80_private_key"]
        assert MlDsa44PrivateKey.from_hex(bytes.fromhex(seed_vec["seed_hex"])) == sk
        assert MlDsa44PrivateKey.from_hex("0x" + seed_vec["seed_hex"], strict=False) == sk

        pk = sk.public_key()
        assert len(pk.to_crypto_bytes()) == MlDsa44PublicKey.LENGTH == 1312
        assert pk.to_crypto_bytes().hex() == seed_vec["public_key_hex"]
        assert str(pk) == "0x" + seed_vec["public_key_hex"]

        msg = bytes.fromhex(sig_vec["message_hex"])
        assert msg == sig_vec["message_utf8"].encode("utf-8")
        det_sig = MlDsa44Signature.from_str(sig_vec["deterministic_signature_hex"])
        assert len(det_sig.data()) == MlDsa44Signature.LENGTH == 2420
        assert pk.verify(msg, det_sig)
        assert AnyPublicKey(pk).verify(msg, det_sig)
        assert AnyPublicKey(pk).verify(msg, AnySignature(det_sig))

        # Tampered message / signature / all-zero signature / wrong key / wrong scheme.
        assert not pk.verify(b"wrong message", det_sig)
        flipped = bytearray(det_sig.data())
        flipped[0] ^= 0x01
        assert not pk.verify(msg, MlDsa44Signature(bytes(flipped)))
        assert not pk.verify(msg, MlDsa44Signature(b"\x00" * MlDsa44Signature.LENGTH))
        other_sk = MlDsa44PrivateKey.generate()
        assert not other_sk.public_key().verify(msg, det_sig)
        ed_sig = Ed25519PrivateKey.generate().sign(msg)
        assert not pk.verify(msg, ed_sig)

    def test_hedged_signing_produces_distinct_valid_signatures(self):
        sk = MlDsa44PrivateKey.from_str(VECTORS["seed_vector"]["aip80_private_key"], strict=True)
        pk = sk.public_key()
        msg = b"hello aptos"

        sig1 = sk.sign(msg)
        sig2 = sk.sign(msg)
        assert len(sig1.data()) == 2420
        assert len(sig2.data()) == 2420
        assert sig1 != sig2
        assert pk.verify(msg, sig1)
        assert pk.verify(msg, sig2)

    def test_generate_and_equality(self):
        sk1 = MlDsa44PrivateKey.generate()
        sk2 = MlDsa44PrivateKey.generate()
        assert sk1 != sk2
        assert sk1 == MlDsa44PrivateKey(bytes.fromhex(sk1.hex()[2:]))
        assert sk1.__eq__(object()) is NotImplemented

        pk1 = sk1.public_key()
        assert pk1 == MlDsa44PublicKey(pk1.to_crypto_bytes())
        assert hash(pk1) == hash(MlDsa44PublicKey(pk1.to_crypto_bytes()))
        assert pk1 != sk2.public_key()
        assert pk1.__eq__(object()) is NotImplemented

        sig1 = sk1.sign(b"msg")
        assert sig1 == MlDsa44Signature(sig1.data())
        assert hash(sig1) == hash(MlDsa44Signature(sig1.data()))
        assert sig1.__eq__(object()) is NotImplemented


class TestFormattingAndValidation:
    def test_private_key_redacted(self):
        sk = MlDsa44PrivateKey(bytes(range(32)))
        assert str(sk) == "MlDsa44PrivateKey(<redacted>)"
        assert repr(sk) == "MlDsa44PrivateKey(<redacted>)"
        assert "00010203" not in str(sk)

    def test_aip80_prefixes(self):
        sk = MlDsa44PrivateKey(bytes(range(32)))
        pk = sk.public_key()
        sig = sk.sign(b"aip80")

        assert sk.aip80().startswith("ml-dsa-44-priv-0x")
        assert pk.aip80().startswith("ml-dsa-44-pub-0x")
        assert sig.aip80().startswith("ml-dsa-44-sig-0x")

        assert MlDsa44PrivateKey.from_str(sk.aip80(), strict=True) == sk
        assert MlDsa44PublicKey.from_str(pk.aip80()) == pk
        assert MlDsa44PublicKey.from_str(str(pk)) == pk
        assert MlDsa44PublicKey.from_str(pk.to_crypto_bytes().hex()) == pk
        assert MlDsa44Signature.from_str(sig.aip80()) == sig
        assert MlDsa44Signature.from_str(str(sig)) == sig
        assert MlDsa44Signature.from_str(sig.data().hex()) == sig

        raw_hex = bytes(range(32)).hex()
        with pytest.raises(InvalidKeyError):
            MlDsa44PrivateKey.from_str(sk.hex(), strict=True)
        with pytest.raises(InvalidKeyError):
            MlDsa44PrivateKey.from_hex(bytes(range(32)), strict=True)
        with pytest.raises(InvalidKeyError):
            MlDsa44PrivateKey.from_str(f"ed25519-priv-{sk.hex()}", strict=True)
        for bad_strict in (
            f"ml-dsa-44-priv-{raw_hex}",
            f"ml-dsa-44-priv-0X{raw_hex}",
            f"ml-dsa-44-priv- 0x{raw_hex}",
            f"ml-dsa-44-priv-0x{raw_hex} ",
        ):
            with pytest.raises(InvalidKeyError):
                MlDsa44PrivateKey.from_str(bad_strict, strict=True)
            with pytest.raises(InvalidKeyError):
                MlDsa44PrivateKey.from_hex(bad_strict, strict=True)
        # Non-strict mode still accepts prefix without 0x.
        assert MlDsa44PrivateKey.from_str(f"ml-dsa-44-priv-{raw_hex}", strict=False) == sk

    @pytest.mark.parametrize("bad_len", [0, 1, 31, 33, 48, 64, 2560])
    def test_private_key_length_validation(self, bad_len: int):
        with pytest.raises(InvalidKeyError):
            MlDsa44PrivateKey(b"\x00" * bad_len)

    def test_private_key_type_validation(self):
        with pytest.raises(InvalidKeyError):
            MlDsa44PrivateKey("not bytes")  # type: ignore[arg-type]

    @pytest.mark.parametrize("bad_len", [0, 32, 1311, 1313])
    def test_public_key_length_validation(self, bad_len: int):
        with pytest.raises(InvalidKeyError):
            MlDsa44PublicKey(b"\x00" * bad_len)

    def test_public_key_type_and_hex_validation(self):
        with pytest.raises(InvalidKeyError):
            MlDsa44PublicKey(123)  # type: ignore[arg-type]
        for bad in ["zz" * 1312, "0x" + "00" * 1311 + "0", " 00" * 1312]:
            with pytest.raises(InvalidKeyError):
                MlDsa44PublicKey.from_str(bad)

    @pytest.mark.parametrize("bad_len", [0, 64, 2419, 2421])
    def test_signature_length_validation(self, bad_len: int):
        with pytest.raises(InvalidSignatureError):
            MlDsa44Signature(b"\x00" * bad_len)

    def test_signature_type_and_hex_validation(self):
        with pytest.raises(InvalidSignatureError):
            MlDsa44Signature(123)  # type: ignore[arg-type]
        for bad in ["zz" * 2420, "0x0", "00 " * 2420]:
            with pytest.raises(InvalidSignatureError):
                MlDsa44Signature.from_str(bad)


class TestBcsAndAccount:
    def test_bcs_wire_encodings(self):
        sk = MlDsa44PrivateKey.from_str(VECTORS["seed_vector"]["aip80_private_key"], strict=True)
        pk = sk.public_key()
        sig = MlDsa44Signature.from_str(VECTORS["signature_vector"]["deterministic_signature_hex"])

        # Private key BCS: ULEB128(32) = 0x20 || 32B seed (33 bytes total)
        ser = Serializer()
        sk.serialize(ser)
        sk_bcs = ser.output()
        assert len(sk_bcs) == 33
        assert sk_bcs[:1] == b"\x20"
        assert MlDsa44PrivateKey.deserialize(Deserializer(sk_bcs)) == sk

        # Public key BCS: ULEB128(1312) = 0xa0 0x0a || 1312B pk (1314 bytes total)
        ser = Serializer()
        pk.serialize(ser)
        pk_bcs = ser.output()
        assert len(pk_bcs) == 1314
        assert pk_bcs[:2] == b"\xa0\x0a"
        assert MlDsa44PublicKey.deserialize(Deserializer(pk_bcs)) == pk

        # AnyPublicKey BCS: variant 6 || pk_bcs (1315 bytes total)
        any_pk = AnyPublicKey(pk)
        assert any_pk.variant == AnyPublicKeyVariant.ML_DSA_44 == 6
        any_pk_bcs = any_pk.to_crypto_bytes()
        assert len(any_pk_bcs) == 1315
        assert any_pk_bcs[:3] == b"\x06\xa0\x0a"
        assert AnyPublicKey.deserialize(Deserializer(any_pk_bcs)) == any_pk

        # Signature BCS: ULEB128(2420) = 0xf4 0x12 || 2420B sig (2422 bytes total)
        ser = Serializer()
        sig.serialize(ser)
        sig_bcs = ser.output()
        assert len(sig_bcs) == 2422
        assert sig_bcs[:2] == b"\xf4\x12"
        assert MlDsa44Signature.deserialize(Deserializer(sig_bcs)) == sig

        # AnySignature BCS: variant 5 || sig_bcs (2423 bytes total)
        any_sig = AnySignature(sig)
        assert any_sig.variant == AnySignatureVariant.ML_DSA_44 == 5
        ser = Serializer()
        any_sig.serialize(ser)
        any_sig_bcs = ser.output()
        assert len(any_sig_bcs) == 2423
        assert any_sig_bcs[:3] == b"\x05\xf4\x12"
        assert AnySignature.deserialize(Deserializer(any_sig_bcs)) == any_sig

    def test_auth_key_account_and_simulation(self):
        sk = MlDsa44PrivateKey.from_str(VECTORS["seed_vector"]["aip80_private_key"], strict=True)
        pk = sk.public_key()
        expected_addr = "0x044c40b6eb07f92061b21e81ccad59af7431cc5c16f9d87cc4f4a38bf8831373"
        assert str(AuthenticationKey.from_public_key(pk).account_address()) == expected_addr
        assert (
            str(AuthenticationKey.from_public_key(AnyPublicKey(pk)).account_address())
            == expected_addr
        )

        acct = Account.from_private_key(sk)
        assert str(acct.address) == expected_addr

        gen_acct = Account.generate_ml_dsa_44()
        assert isinstance(gen_acct.private_key, MlDsa44PrivateKey)
        assert isinstance(gen_acct.public_key, MlDsa44PublicKey)
        sig = gen_acct.sign(b"test")
        assert gen_acct.public_key.verify(b"test", sig)

        payload = TransactionPayload(
            EntryFunction.natural(
                "0x1::aptos_account",
                "transfer",
                [],
                [
                    TransactionArgument(
                        AccountAddress.from_str_relaxed("0xb0b"), Serializer.struct
                    ),
                    TransactionArgument(1000, Serializer.u64),
                ],
            )
        )
        raw = RawTransaction(acct.address, 0, payload, 200000, 100, 1900000000, 4)
        for sim_key in (pk, AnyPublicKey(pk)):
            sim_auth = raw.sign_simulated(sim_key)
            assert sim_auth.variant == AccountAuthenticator.SINGLE_KEY
            assert sim_auth.authenticator.signature.variant == AnySignatureVariant.ML_DSA_44
            assert sim_auth.authenticator.signature.data() == b"\x00" * MlDsa44Signature.LENGTH


class TestOpenSSLSupportGuard:
    def test_is_supported_uses_module_checker_when_present(self, monkeypatch):
        monkeypatch.setattr(mldsa_mod.mldsa, "is_supported", lambda: False, raising=False)
        assert not mldsa_mod.is_supported()
        monkeypatch.setattr(mldsa_mod.mldsa, "is_supported", lambda: True, raising=False)
        assert mldsa_mod.is_supported()

    def test_unsupported_backend_guards_crypto_but_allows_serialization(self, monkeypatch):
        seed_hex = VECTORS["seed_vector"]["seed_hex"]
        pk_hex = VECTORS["seed_vector"]["public_key_hex"]
        sig_hex = VECTORS["signature_vector"]["deterministic_signature_hex"]

        monkeypatch.setattr(mldsa_mod, "is_supported", lambda: False)

        # Serialization, AIP-80, HD derivation, and address derivation from PK still work.
        sk = MlDsa44PrivateKey.from_str(VECTORS["seed_vector"]["aip80_private_key"], strict=True)
        assert sk.hex() == "0x" + seed_hex
        ser = Serializer()
        sk.serialize(ser)
        assert MlDsa44PrivateKey.deserialize(Deserializer(ser.output())) == sk

        derived = MlDsa44PrivateKey.from_derivation_path_inner("m/0'", SLIP_0010_SEED)
        assert derived.hex() == "0x" + SLIP_0010_VECTORS[1][1]

        pk = MlDsa44PublicKey.from_str(pk_hex)
        any_pk = AnyPublicKey(pk)
        auth_key = AuthenticationKey.from_public_key(pk)
        assert (
            str(auth_key.account_address())
            == "0x044c40b6eb07f92061b21e81ccad59af7431cc5c16f9d87cc4f4a38bf8831373"
        )
        assert AnyPublicKey.deserialize(Deserializer(any_pk.to_crypto_bytes())) == any_pk

        sig = MlDsa44Signature.from_str(sig_hex)
        ser = Serializer()
        AnySignature(sig).serialize(ser)
        assert AnySignature.deserialize(Deserializer(ser.output())) == AnySignature(sig)

        # Keygen, public key expansion, signing, and verification raise clear RuntimeError.
        with pytest.raises(RuntimeError, match="OpenSSL 3.5"):
            MlDsa44PrivateKey.generate()
        with pytest.raises(RuntimeError, match="OpenSSL 3.5"):
            sk.public_key()
        with pytest.raises(RuntimeError, match="OpenSSL 3.5"):
            sk.sign(b"msg")
        with pytest.raises(RuntimeError, match="OpenSSL 3.5"):
            pk.verify(b"msg", sig)

    def test_unsupported_algorithm_converted_to_runtime_error(self, monkeypatch):
        def _raise(*_args: object, **_kwargs: object) -> Any:
            raise UnsupportedAlgorithm("no mldsa")

        monkeypatch.setattr(mldsa_mod.mldsa.MLDSA44PrivateKey, "generate", staticmethod(_raise))
        monkeypatch.setattr(
            mldsa_mod.mldsa.MLDSA44PrivateKey, "from_seed_bytes", staticmethod(_raise)
        )
        monkeypatch.setattr(
            mldsa_mod.mldsa.MLDSA44PublicKey, "from_public_bytes", staticmethod(_raise)
        )

        sk = MlDsa44PrivateKey(bytes(range(32)))
        pk = MlDsa44PublicKey(bytes.fromhex(VECTORS["seed_vector"]["public_key_hex"]))
        sig = MlDsa44Signature(
            bytes.fromhex(VECTORS["signature_vector"]["deterministic_signature_hex"])
        )

        with pytest.raises(RuntimeError, match="OpenSSL 3.5"):
            MlDsa44PrivateKey.generate()
        with pytest.raises(RuntimeError, match="OpenSSL 3.5"):
            sk.public_key()
        with pytest.raises(RuntimeError, match="OpenSSL 3.5"):
            pk.verify(b"hello aptos", sig)


class TestHdDerivation:
    @pytest.mark.parametrize(
        ("mnemonic", "path", "seed_hex", "pk_sha256", "bcs_any_pk_sha256", "address"),
        MNEMONIC_VECTORS,
    )
    def test_mnemonic_vectors(
        self,
        mnemonic: str,
        path: str,
        seed_hex: str,
        pk_sha256: str,
        bcs_any_pk_sha256: str,
        address: str,
    ):
        sk = MlDsa44PrivateKey.from_derivation_path(path, mnemonic)
        assert sk.hex() == "0x" + seed_hex
        assert derive_ml_dsa_44_private_key(mnemonic, path) == sk

        pk = sk.public_key()
        assert hashlib.sha256(pk.to_crypto_bytes()).hexdigest() == pk_sha256
        assert hashlib.sha256(AnyPublicKey(pk).to_crypto_bytes()).hexdigest() == bcs_any_pk_sha256

        acct = Account.from_mnemonic(mnemonic, path, ml_dsa_44=True)
        assert acct.private_key == sk
        assert str(acct.address) == address

    @pytest.mark.parametrize(("path", "expected_seed_hex"), SLIP_0010_VECTORS)
    def test_slip_0010_raw_seed_vectors(self, path: str, expected_seed_hex: str):
        sk = MlDsa44PrivateKey.from_derivation_path_inner(path, SLIP_0010_SEED)
        assert sk.hex() == "0x" + expected_seed_hex

    def test_mnemonic_whitespace_and_case_normalization(self):
        mnemonic, path, seed_hex, *_ = MNEMONIC_VECTORS[0]
        messy = "  " + "   ".join(mnemonic.upper().split()) + "\n"
        assert MlDsa44PrivateKey.from_derivation_path(path, messy).hex() == "0x" + seed_hex

    def test_invalid_mnemonic_rejected_without_leaking_words(self):
        secret_word = "supersecretbadword"
        bad_mnemonic = f"{secret_word} " + " ".join(["abandon"] * 11)
        with pytest.raises(InvalidMnemonicError) as exc_info:
            MlDsa44PrivateKey.from_derivation_path("m/44'/637'/0'/0'/0'", bad_mnemonic)
        assert secret_word not in str(exc_info.value)

        with pytest.raises(InvalidMnemonicError):
            derive_ml_dsa_44_private_key("abandon " * 12)

    @pytest.mark.parametrize(
        "bad_path",
        [
            "m/44'/637'/0'/0/0",
            "m/44'/637'/0'/0'/0",
            "m/44'/60'/0'/0'/0'",
            "m/44'/637'/0'/0'",
            "m/44'/637'/0'/0'/0'/0'",
            "m/44'/637'/2147483648'/0'/0'",
            "m/44'/637'/-1'/0'/0'",
            "m/44'/637'//0'/0'",
            "m/44'/637'/٠'/0'/0'",
            "m/44'/637'/00'/0'/0'",
            "m/44'/637'/0'/01'/0'",
            "m/44'/637'/0'/0'/007'",
            "x/44'/637'/0'/0'/0'",
            "m",
        ],
    )
    def test_invalid_aptos_paths_rejected(self, bad_path: str):
        mnemonic = MNEMONIC_VECTORS[0][0]
        with pytest.raises(InvalidKeyError):
            MlDsa44PrivateKey.from_derivation_path(bad_path, mnemonic)
        with pytest.raises(InvalidMnemonicError):
            derive_ml_dsa_44_private_key(mnemonic, bad_path)

    @pytest.mark.parametrize(
        "bad_inner_path", ["x/0'", "m/", "m/0", "m/2147483648'", "m/00'", "m/0'/01'", ""]
    )
    def test_invalid_inner_paths_rejected(self, bad_inner_path: str):
        with pytest.raises(InvalidKeyError):
            MlDsa44PrivateKey.from_derivation_path_inner(bad_inner_path, SLIP_0010_SEED)

    def test_account_from_mnemonic_conflicting_scheme_flags(self):
        phrase = generate_mnemonic()
        with pytest.raises(ValueError, match="Only one of"):
            Account.from_mnemonic(phrase, secp256k1=True, ml_dsa_44=True)
        with pytest.raises(ValueError, match="Only one of"):
            Account.from_mnemonic(phrase, slh_dsa_sha2_128s=True, ml_dsa_44=True)
