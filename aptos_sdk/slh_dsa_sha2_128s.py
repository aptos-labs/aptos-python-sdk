# Copyright © Aptos Foundation
# SPDX-License-Identifier: Apache-2.0

"""
SLH-DSA-SHA2-128s (FIPS 205 / SPHINCS+) post-quantum signatures (AIP-137).

On-chain encoding (aptos-core):

* private key: the 48-byte "three seeds" value ``SK.seed || SK.prf || PK.seed``; the
  64-byte FIPS 205 secret key is ``three_seeds || PK.root`` (``PK.root`` is recomputed)
* public key: 32 bytes (``PK.seed || PK.root``)
* signature: 7,856 bytes, FIPS 205 pure mode with an empty context
* ``AnyPublicKey`` variant 5, ``AnySignature`` variant 4 (see
  :mod:`aptos_sdk.asymmetric_crypto_wrapper`); accounts use the SingleKey (2) or
  MultiKey (3) authentication key schemes.

Signing and verification are delegated to the optional ``pqcrypto`` dependency
(``pip install "aptos-sdk[slh-dsa-sha2-128s]"``), the same backend the v2 SDK
(:mod:`aptos_sdk.v2.crypto.slh_dsa_sha2_128s`) uses. Key handling, BCS
(de)serialization, address derivation, and deriving the public key from the 48-byte
seed value only need the standard library, so on-chain data can be decoded without
``pqcrypto`` installed. The small pure-Python ``PK.root`` derivation is kept here rather
than imported from ``aptos_sdk.v2`` because importing any v2 module loads the whole v2
client; a unit test checks that both derivations agree.

``pqcrypto`` only signs in the FIPS 205 *hedged* (randomized) mode, while aptos-core
and the shared cross-SDK vectors use the deterministic mode (``opt_rand = PK.seed``).
Verification is identical for both, so SDK signatures are valid on-chain, but signing
the same message twice yields different signatures.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any

from . import asymmetric_crypto
from .bcs import Deserializer, Serializer
from .errors import InvalidKeyError, InvalidSignatureError

#: AIP-80 style prefixes for SLH-DSA-SHA2-128s keys and signatures.
PRIVATE_KEY_PREFIX = "slh-dsa-sha2-128s-priv-"
PUBLIC_KEY_PREFIX = "slh-dsa-sha2-128s-pub-"
SIGNATURE_PREFIX = "slh-dsa-sha2-128s-sig-"

# FIPS 205 parameters for SLH-DSA-SHA2-128s.
_N = 16  # security parameter (bytes)
_WOTS_LEN = 35  # len1 (32) + len2 (3) for w = 16
_XMSS_HEIGHT = 9  # h / d = 63 / 7
_TOP_LAYER = 6  # d - 1

# ADRS types (FIPS 205 section 4.2).
_ADRS_WOTS_HASH = 0
_ADRS_WOTS_PK = 1
_ADRS_TREE = 2
_ADRS_WOTS_PRF = 5


def _load_pqcrypto() -> Any:
    """Import the optional SLH-DSA backend, with an actionable error if absent."""
    try:
        from pqcrypto.sign import slh_dsa_sha2_128s
    except ImportError as exc:
        raise ImportError(
            "SLH-DSA-SHA2-128s signing/verification requires the optional 'pqcrypto' "
            'dependency. Install it with: pip install "aptos-sdk[slh-dsa-sha2-128s]"'
        ) from exc
    return slh_dsa_sha2_128s


def _adrs(layer: int, tree: int, type_: int, word3: int, word4: int, word5: int) -> bytes:
    return (
        layer.to_bytes(4, "big")
        + tree.to_bytes(12, "big")
        + type_.to_bytes(4, "big")
        + word3.to_bytes(4, "big")
        + word4.to_bytes(4, "big")
        + word5.to_bytes(4, "big")
    )


def _sha2_hash(pk_seed: bytes, adrs: bytes, message: bytes) -> bytes:
    """F / PRF / H / T_l for the SHA2 category-1 instantiation (FIPS 205 section 11.2)."""
    compressed = adrs[3:4] + adrs[8:16] + adrs[19:32]  # ADRS^c
    digest = hashlib.sha256(pk_seed + b"\x00" * (64 - _N) + compressed + message)
    return digest.digest()[:_N]


def _wots_public_key(sk_seed: bytes, pk_seed: bytes, keypair: int) -> bytes:
    chains = bytearray()
    for chain in range(_WOTS_LEN):
        value = _sha2_hash(
            pk_seed, _adrs(_TOP_LAYER, 0, _ADRS_WOTS_PRF, keypair, chain, 0), sk_seed
        )
        for step in range(15):
            value = _sha2_hash(
                pk_seed, _adrs(_TOP_LAYER, 0, _ADRS_WOTS_HASH, keypair, chain, step), value
            )
        chains.extend(value)
    return _sha2_hash(pk_seed, _adrs(_TOP_LAYER, 0, _ADRS_WOTS_PK, keypair, 0, 0), bytes(chains))


def _xmss_node(sk_seed: bytes, pk_seed: bytes, index: int, height: int) -> bytes:
    if height == 0:
        return _wots_public_key(sk_seed, pk_seed, index)
    left = _xmss_node(sk_seed, pk_seed, 2 * index, height - 1)
    right = _xmss_node(sk_seed, pk_seed, 2 * index + 1, height - 1)
    return _sha2_hash(pk_seed, _adrs(_TOP_LAYER, 0, _ADRS_TREE, 0, height, index), left + right)


def derive_public_key_bytes(three_seeds: bytes) -> bytes:
    """
    Derive the 32-byte public key ``PK.seed || PK.root`` from the 48-byte private key.

    :param three_seeds: ``SK.seed || SK.prf || PK.seed``.
    :return: The public key bytes.
    """
    if len(three_seeds) != PrivateKey.LENGTH:
        raise InvalidKeyError(
            f"SLH-DSA-SHA2-128s private key must be {PrivateKey.LENGTH} bytes, "
            f"got {len(three_seeds)}"
        )
    sk_seed, pk_seed = three_seeds[:_N], three_seeds[2 * _N : 3 * _N]
    return pk_seed + _xmss_node(sk_seed, pk_seed, 0, _XMSS_HEIGHT)


def _parse_prefixed_hex(value: str, prefix: str, error_cls: type[Exception]) -> bytes:
    if not isinstance(value, str):
        raise error_cls("Input value must be a string.")
    if value.startswith(prefix):
        value = value[len(prefix) :]
    return asymmetric_crypto.strict_hex_to_bytes(value, error_cls)


def _require_bytes(value: object, what: str, error_cls: type[Exception]) -> bytes:
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise error_cls(f"SLH-DSA-SHA2-128s {what} must be bytes, got {type(value).__name__}")
    return bytes(value)


class PrivateKey(asymmetric_crypto.PrivateKey):
    """SLH-DSA-SHA2-128s private key (48-byte ``SK.seed || SK.prf || PK.seed``)."""

    LENGTH: int = 48

    _three_seeds: bytes
    _public_key: PublicKey | None

    def __init__(self, three_seeds: bytes):
        three_seeds = _require_bytes(three_seeds, "private key", InvalidKeyError)
        if len(three_seeds) != PrivateKey.LENGTH:
            raise InvalidKeyError(
                f"SLH-DSA-SHA2-128s private key must be {PrivateKey.LENGTH} bytes, "
                f"got {len(three_seeds)}"
            )
        self._three_seeds = three_seeds
        self._public_key = None

    def __eq__(self, other: object):
        if not isinstance(other, PrivateKey):
            return NotImplemented
        return hmac.compare_digest(self._three_seeds, other._three_seeds)

    def __str__(self) -> str:
        # Never render key material implicitly (logs, f-strings, tracebacks). Use the
        # explicit ``aip80()`` / ``hex()`` accessors to obtain the secret.
        return "slh_dsa_sha2_128s.PrivateKey(<redacted>)"

    def __repr__(self) -> str:
        return self.__str__()

    @classmethod
    def from_hex(cls, value: str | bytes, strict: bool | None = None) -> PrivateKey:
        """
        Parse a hex string, bytes, or AIP-80 compliant string to a private key.

        Hex is parsed strictly: whitespace, stray characters, and odd lengths are rejected.

        :param value: A hex string, byte array, or AIP-80 compliant string.
        :param strict: If true, the value MUST be an AIP-80 compliant string.
        :return: Parsed SLH-DSA-SHA2-128s private key.
        """
        if isinstance(value, bytes) and strict:
            raise InvalidKeyError(
                "Invalid HexString input. Must be AIP-80 compliant string, got raw bytes."
            )
        return cls(
            cls.parse_hex_input(
                value, asymmetric_crypto.PrivateKeyVariant.SlhDsaSha2128s, strict, strict_hex=True
            )
        )

    @classmethod
    def from_str(cls, value: str, strict: bool | None = None) -> PrivateKey:
        """
        Parse a hex string or an AIP-80 compliant string to a private key.

        :param value: A hex string or AIP-80 compliant string.
        :param strict: If true, the value MUST be compliant with AIP-80.
        :return: Parsed SLH-DSA-SHA2-128s private key.
        """
        return cls.from_hex(value, strict)

    def hex(self) -> str:
        return f"0x{self._three_seeds.hex()}"

    def aip80(self) -> str:
        return PrivateKey.format_private_key(
            self.hex(), asymmetric_crypto.PrivateKeyVariant.SlhDsaSha2128s
        )

    def public_key(self) -> PublicKey:
        # Deriving PK.root takes ~0.25 s in pure Python, so cache it.
        if self._public_key is None:
            self._public_key = PublicKey(derive_public_key_bytes(self._three_seeds))
        return self._public_key

    @classmethod
    def random(cls) -> PrivateKey:
        return cls(secrets.token_bytes(cls.LENGTH))

    def sign(self, data: bytes) -> Signature:
        public_key = self.public_key().to_crypto_bytes()
        secret_key = self._three_seeds + public_key[_N:]
        backend = _load_pqcrypto()
        signature = bytes(backend.sign(secret_key, data))
        # Self-check: PK.root is derived in pure Python and passed to the backend as
        # part of the 64-byte secret key. A wrong root would make the backend emit
        # signatures that never verify on-chain. Verification is ~1000x cheaper than
        # signing, so check every signature before it can be submitted.
        try:
            backend.verify(public_key, data, signature)
        except Exception as exc:
            raise InvalidKeyError(
                "SLH-DSA-SHA2-128s self-check failed: the produced signature does not "
                "verify against the derived public key"
            ) from exc
        return Signature(signature)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> PrivateKey:
        return cls(deserializer.to_bytes())

    def serialize(self, serializer: Serializer):
        serializer.to_bytes(self._three_seeds)


class PublicKey(asymmetric_crypto.PublicKey):
    """SLH-DSA-SHA2-128s public key (32 bytes, ``PK.seed || PK.root``)."""

    LENGTH: int = 32

    _raw: bytes

    def __init__(self, raw: bytes):
        raw = _require_bytes(raw, "public key", InvalidKeyError)
        if len(raw) != PublicKey.LENGTH:
            raise InvalidKeyError(
                f"SLH-DSA-SHA2-128s public key must be {PublicKey.LENGTH} bytes, got {len(raw)}"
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
        return f"slh_dsa_sha2_128s.PublicKey({self.hex()})"

    @classmethod
    def from_str(cls, value: str) -> PublicKey:
        """
        Parse a (strict) hex string, optionally prefixed with ``slh-dsa-sha2-128s-pub-``.

        :param value: The encoded public key.
        :return: Parsed SLH-DSA-SHA2-128s public key.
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
        backend = _load_pqcrypto()
        try:
            backend.verify(self._raw, data, signature.data())
        except Exception:
            return False
        return True

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> PublicKey:
        return cls(deserializer.to_bytes())

    def serialize(self, serializer: Serializer):
        serializer.to_bytes(self._raw)


class Signature(asymmetric_crypto.Signature):
    """SLH-DSA-SHA2-128s signature (7,856 bytes)."""

    LENGTH: int = 7856

    _signature: bytes

    def __init__(self, signature: bytes):
        signature = _require_bytes(signature, "signature", InvalidSignatureError)
        if len(signature) != Signature.LENGTH:
            raise InvalidSignatureError(
                f"SLH-DSA-SHA2-128s signature must be {Signature.LENGTH} bytes, "
                f"got {len(signature)}"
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
        return f"slh_dsa_sha2_128s.Signature({self._signature[:8].hex()}...)"

    @classmethod
    def from_str(cls, value: str) -> Signature:
        """
        Parse a (strict) hex string, optionally prefixed with ``slh-dsa-sha2-128s-sig-``.

        :param value: The encoded signature.
        :return: Parsed SLH-DSA-SHA2-128s signature.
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
