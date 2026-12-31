# Copyright © Aptos Foundation
# SPDX-License-Identifier: Apache-2.0

"""
ML-DSA-44 (FIPS 204 / CRYSTALS-Dilithium2) post-quantum signatures.

On-chain encoding (aptos-core):

* private key: 32-byte FIPS 204 seed ``ξ`` (never the 2,560-byte expanded secret key)
* public key: 1,312 bytes
* signature: 2,420 bytes, FIPS 204 pure mode with an empty context (``context=None``)
* ``AnyPublicKey`` variant 6, ``AnySignature`` variant 5 (see
  :mod:`aptos_sdk.asymmetric_crypto_wrapper`); accounts use the SingleKey (2) or
  MultiKey (3) authentication key schemes.
* hardened SLIP-0010-style mnemonic derivation (``"ML-DSA-44 seed"``).

Key generation, signing, and verification delegate to
``cryptography.hazmat.primitives.asymmetric.mldsa`` from core
``cryptography>=50.0.2``. Operations that require OpenSSL >= 3.5 are guarded with
:func:`is_supported`, while key construction, BCS (de)serialization, AIP-80
encoding/parsing, and address derivation from public keys work regardless of OpenSSL
version.

Signing uses FIPS 204 *hedged* (randomized) signing by default
(``sk.sign(data, context=None)``), matching the on-chain verifier while resisting
side-channel and fault attacks.
"""

from __future__ import annotations

import hashlib
import hmac

from bip_utils import Bip39Languages, Bip39MnemonicValidator, Bip39SeedGenerator
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.backends.openssl.backend import backend as _openssl_backend
from cryptography.hazmat.primitives.asymmetric import mldsa

from . import asymmetric_crypto
from .bcs import Deserializer, Serializer
from .errors import InvalidKeyError, InvalidSignatureError

#: AIP-80 style prefixes for ML-DSA-44 keys and signatures.
PRIVATE_KEY_PREFIX = "ml-dsa-44-priv-"
PUBLIC_KEY_PREFIX = "ml-dsa-44-pub-"
SIGNATURE_PREFIX = "ml-dsa-44-sig-"

_HARDENED_OFFSET = 0x80000000


def is_supported() -> bool:
    """Return True if the installed cryptography/OpenSSL backend supports ML-DSA-44."""
    module_checker = getattr(mldsa, "is_supported", None)
    if callable(module_checker):
        return bool(module_checker())
    backend_checker = getattr(_openssl_backend, "mldsa_supported", None)
    return bool(backend_checker()) if callable(backend_checker) else False


def _unsupported_error() -> RuntimeError:
    return RuntimeError(
        "ML-DSA-44 requires cryptography>=50.0.2 linked against OpenSSL 3.5 or newer. "
        "Install an official cryptography wheel (which bundles OpenSSL 4.0+)."
    )


def _require_mldsa_support() -> None:
    if not is_supported():
        raise _unsupported_error()


def _parse_prefixed_hex(value: str, prefix: str, error_cls: type[Exception]) -> bytes:
    if not isinstance(value, str):
        raise error_cls("Input value must be a string.")
    if value.startswith(prefix):
        value = value[len(prefix) :]
    return asymmetric_crypto.strict_hex_to_bytes(value, error_cls)


def _require_bytes(value: object, what: str, error_cls: type[Exception]) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise error_cls(f"ML-DSA-44 {what} must be bytes, got {type(value).__name__}")
    return bytes(value)


def _hmac_sha512(key: bytes, data: bytes) -> tuple[bytes, bytes]:
    digest = hmac.new(key, data, hashlib.sha512).digest()
    return digest[:32], digest[32:]


def _parse_hardened_index(segment: str, path: str) -> int:
    if not segment.endswith("'"):
        raise InvalidKeyError(
            f"Invalid derivation path {path}: ML-DSA-44 supports hardened derivation only"
        )
    digits = segment[:-1]
    if (
        not digits
        or not digits.isascii()
        or not digits.isdigit()
        or (len(digits) > 1 and digits[0] == "0")
    ):
        raise InvalidKeyError(f"Invalid derivation path {path}")
    index = int(digits)
    if index >= _HARDENED_OFFSET:
        raise InvalidKeyError(f"Invalid derivation path {path}")
    return index


def _validate_aptos_derivation_path(path: str) -> None:
    parts = path.split("/")
    if len(parts) != 6 or parts[0] != "m" or parts[1] != "44'" or parts[2] != "637'":
        raise InvalidKeyError(
            f"Invalid derivation path {path}: expected hardened BIP-44 format m/44'/637'/a'/c'/i'"
        )
    for segment in parts[3:]:
        _parse_hardened_index(segment, path)


class PrivateKey(asymmetric_crypto.PrivateKey):
    """ML-DSA-44 private key (32-byte FIPS 204 seed ``ξ``)."""

    LENGTH: int = 32
    SLIP_0010_SEED: str = "ML-DSA-44 seed"

    _seed: bytes
    _backend_key: mldsa.MLDSA44PrivateKey | None
    _public_key: PublicKey | None

    def __init__(self, seed: bytes):
        seed = _require_bytes(seed, "private key", InvalidKeyError)
        if len(seed) != PrivateKey.LENGTH:
            raise InvalidKeyError(
                f"ML-DSA-44 private key must be {PrivateKey.LENGTH} bytes, got {len(seed)}"
            )
        self._seed = seed
        self._backend_key = None
        self._public_key = None

    def __eq__(self, other: object):
        if not isinstance(other, PrivateKey):
            return NotImplemented
        return hmac.compare_digest(self._seed, other._seed)

    def __str__(self) -> str:
        # Never render key material implicitly (logs, f-strings, tracebacks). Use the
        # explicit ``aip80()`` / ``hex()`` accessors to obtain the secret.
        return "ml_dsa_44.PrivateKey(<redacted>)"

    def __repr__(self) -> str:
        return self.__str__()

    def _get_backend_key(self) -> mldsa.MLDSA44PrivateKey:
        if self._backend_key is None:
            _require_mldsa_support()
            try:
                self._backend_key = mldsa.MLDSA44PrivateKey.from_seed_bytes(self._seed)
            except UnsupportedAlgorithm as exc:
                raise _unsupported_error() from exc
        return self._backend_key

    @classmethod
    def from_hex(cls, value: str | bytes, strict: bool | None = None) -> PrivateKey:
        """
        Parse a hex string, bytes, or AIP-80 compliant string to a private key.

        Hex is parsed strictly: whitespace, stray characters, and odd lengths are rejected.

        :param value: A hex string, byte array, or AIP-80 compliant string.
        :param strict: If true, the value MUST be an AIP-80 compliant string
            (``ml-dsa-44-priv-0x<hex>``).
        :return: Parsed ML-DSA-44 private key.
        """
        if strict:
            if isinstance(value, bytes):
                raise InvalidKeyError(
                    "Invalid HexString input. Must be AIP-80 compliant string, got raw bytes."
                )
            if not isinstance(value, str):
                raise TypeError("Input value must be a string or bytes.")
            if not value.startswith(f"{PRIVATE_KEY_PREFIX}0x"):
                raise InvalidKeyError("Invalid HexString input. Must be AIP-80 compliant string.")
        return cls(
            cls.parse_hex_input(
                value, asymmetric_crypto.PrivateKeyVariant.MlDsa44, strict, strict_hex=True
            )
        )

    @classmethod
    def from_str(cls, value: str, strict: bool | None = None) -> PrivateKey:
        """
        Parse a hex string or an AIP-80 compliant string to a private key.

        :param value: A hex string or AIP-80 compliant string.
        :param strict: If true, the value MUST be compliant with AIP-80.
        :return: Parsed ML-DSA-44 private key.
        """
        return cls.from_hex(value, strict)

    @classmethod
    def from_derivation_path_inner(cls, path: str, seed: bytes) -> PrivateKey:
        """
        Derive from a hardened SLIP-0010-style path and a raw seed.

        The master key is ``HMAC-SHA512("ML-DSA-44 seed", seed)`` and the 32-byte
        ML-DSA-44 seed ``ξ`` is the final derived key ``k_d`` directly (no chain code bytes).
        """
        key, chain_code = _hmac_sha512(cls.SLIP_0010_SEED.encode(), seed)
        if path != "m":
            parts = path.split("/")
            if len(parts) < 2 or parts[0] != "m":
                raise InvalidKeyError(f"Invalid derivation path {path}")
            for segment in parts[1:]:
                index = _parse_hardened_index(segment, path)
                key, chain_code = _hmac_sha512(
                    chain_code, b"\x00" + key + (index + _HARDENED_OFFSET).to_bytes(4, "big")
                )
        return cls(key)

    @classmethod
    def from_derivation_path(cls, path: str, mnemonic: str) -> PrivateKey:
        """Derive from a BIP-39 English mnemonic phrase and a hardened Aptos BIP-44 path."""
        normalized_mnemonic = " ".join(mnemonic.split()).lower()
        if not Bip39MnemonicValidator(Bip39Languages.ENGLISH).IsValid(normalized_mnemonic):
            raise InvalidKeyError("Invalid BIP-39 mnemonic phrase")
        _validate_aptos_derivation_path(path)
        seed = Bip39SeedGenerator(normalized_mnemonic, Bip39Languages.ENGLISH).Generate()
        return cls.from_derivation_path_inner(path, seed)

    def hex(self) -> str:
        return f"0x{self._seed.hex()}"

    def aip80(self) -> str:
        return PrivateKey.format_private_key(
            self.hex(), asymmetric_crypto.PrivateKeyVariant.MlDsa44
        )

    def public_key(self) -> PublicKey:
        if self._public_key is None:
            self._public_key = PublicKey(self._get_backend_key().public_key().public_bytes_raw())
        return self._public_key

    @classmethod
    def random(cls) -> PrivateKey:
        _require_mldsa_support()
        try:
            backend_key = mldsa.MLDSA44PrivateKey.generate()
        except UnsupportedAlgorithm as exc:
            raise _unsupported_error() from exc
        key = cls(backend_key.private_bytes_raw())
        key._backend_key = backend_key
        key._public_key = PublicKey(backend_key.public_key().public_bytes_raw())
        return key

    def sign(self, data: bytes) -> Signature:
        signature = bytes(self._get_backend_key().sign(data, context=None))
        return Signature(signature)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> PrivateKey:
        return cls(deserializer.to_bytes())

    def serialize(self, serializer: Serializer):
        serializer.to_bytes(self._seed)


class PublicKey(asymmetric_crypto.PublicKey):
    """ML-DSA-44 public key (1,312 bytes)."""

    LENGTH: int = 1312

    _raw: bytes

    def __init__(self, raw: bytes):
        raw = _require_bytes(raw, "public key", InvalidKeyError)
        if len(raw) != PublicKey.LENGTH:
            raise InvalidKeyError(
                f"ML-DSA-44 public key must be {PublicKey.LENGTH} bytes, got {len(raw)}"
            )
        self._raw = raw

    def __eq__(self, other: object):
        if not isinstance(other, PublicKey):
            return NotImplemented
        return self._raw == other._raw

    def __hash__(self) -> int:
        return hash(self._raw)

    def __str__(self) -> str:
        return self.hex()

    def __repr__(self) -> str:
        return f"ml_dsa_44.PublicKey({self._raw[:8].hex()}...)"

    @classmethod
    def from_str(cls, value: str) -> PublicKey:
        """
        Parse a (strict) hex string, optionally prefixed with ``ml-dsa-44-pub-``.

        :param value: The encoded public key.
        :return: Parsed ML-DSA-44 public key.
        """
        return cls(_parse_prefixed_hex(value, PUBLIC_KEY_PREFIX, InvalidKeyError))

    def hex(self) -> str:
        return f"0x{self._raw.hex()}"

    def aip80(self) -> str:
        return f"{PUBLIC_KEY_PREFIX}{self.hex()}"

    def to_crypto_bytes(self) -> bytes:
        return self._raw

    def verify(self, data: bytes, signature: asymmetric_crypto.Signature) -> bool:
        if not isinstance(signature, Signature):
            return False
        _require_mldsa_support()
        try:
            backend_pk = mldsa.MLDSA44PublicKey.from_public_bytes(self._raw)
        except UnsupportedAlgorithm as exc:
            raise _unsupported_error() from exc
        try:
            backend_pk.verify(signature.data(), data, context=None)
        except InvalidSignature:
            return False
        return True

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> PublicKey:
        return cls(deserializer.to_bytes())

    def serialize(self, serializer: Serializer):
        serializer.to_bytes(self._raw)


class Signature(asymmetric_crypto.Signature):
    """ML-DSA-44 signature (2,420 bytes)."""

    LENGTH: int = 2420

    _signature: bytes

    def __init__(self, signature: bytes):
        signature = _require_bytes(signature, "signature", InvalidSignatureError)
        if len(signature) != Signature.LENGTH:
            raise InvalidSignatureError(
                f"ML-DSA-44 signature must be {Signature.LENGTH} bytes, got {len(signature)}"
            )
        self._signature = signature

    def __eq__(self, other: object):
        if not isinstance(other, Signature):
            return NotImplemented
        return self._signature == other._signature

    def __hash__(self) -> int:
        return hash(self._signature)

    def __str__(self) -> str:
        return self.hex()

    def __repr__(self) -> str:
        return f"ml_dsa_44.Signature({self._signature[:8].hex()}...)"

    @classmethod
    def from_str(cls, value: str) -> Signature:
        """
        Parse a (strict) hex string, optionally prefixed with ``ml-dsa-44-sig-``.

        :param value: The encoded signature.
        :return: Parsed ML-DSA-44 signature.
        """
        return cls(_parse_prefixed_hex(value, SIGNATURE_PREFIX, InvalidSignatureError))

    def hex(self) -> str:
        return f"0x{self._signature.hex()}"

    def aip80(self) -> str:
        return f"{SIGNATURE_PREFIX}{self.hex()}"

    def data(self) -> bytes:
        return self._signature

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> Signature:
        return cls(deserializer.to_bytes())

    def serialize(self, serializer: Serializer):
        serializer.to_bytes(self._signature)
