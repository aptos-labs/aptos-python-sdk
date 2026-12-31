"""ML-DSA-44 (FIPS 204 / CRYSTALS-Dilithium2) cryptography.

Implements the NIST FIPS 204 Pure ML-DSA-44 post-quantum signature scheme with
empty context (``context=None``):

* private key: 32-byte seed ``ξ`` (never the 2,560-byte expanded secret key)
* public key: 1,312 bytes
* signature: 2,420 bytes
* ``AnyPublicKey`` variant 6 and ``AnySignature`` variant 5
* hardened SLIP-0010-style mnemonic derivation (``"ML-DSA-44 seed"``)

Key generation, signing, and verification delegate to
``cryptography.hazmat.primitives.asymmetric.mldsa`` from core
``cryptography>=50.0.2`` (no optional extras required). Operations that require
OpenSSL >= 3.5 are guarded with :func:`is_supported`, while key construction,
BCS (de)serialization, AIP-80 encoding/parsing, and address derivation from
public keys work regardless of OpenSSL version.

Signing uses FIPS 204 *hedged* (randomized) signing by default
(``sk.sign(data, context=None)``), matching the on-chain verifier while
resisting side-channel and fault attacks.
"""

from __future__ import annotations

import hashlib
import hmac

from bip_utils import Bip39Languages, Bip39MnemonicValidator, Bip39SeedGenerator
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.backends.openssl.backend import backend as _openssl_backend
from cryptography.hazmat.primitives.asymmetric import mldsa

from ..bcs import Deserializer, Serializer
from ..errors import InvalidKeyError, InvalidMnemonicError, InvalidSignatureError
from .keys import PrivateKey as PrivateKeyBase
from .keys import PrivateKeyVariant, hex_to_bytes, parse_hex_input
from .keys import PublicKey as PublicKeyBase
from .keys import Signature as SignatureBase

#: AIP-80 prefix for ML-DSA-44 private-key strings.
PRIVATE_KEY_PREFIX = "ml-dsa-44-priv-"
#: Optional AIP-80 prefix for ML-DSA-44 public-key strings.
PUBLIC_KEY_PREFIX = "ml-dsa-44-pub-"
#: Optional AIP-80 prefix for ML-DSA-44 signature strings.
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


def _parse_prefixed_hex(
    value: str, prefix: str, error_cls: type[InvalidKeyError] | type[InvalidSignatureError]
) -> bytes:
    """Strictly decode hex, optionally preceded by the exact AIP-80 ``prefix``."""
    if isinstance(value, str) and value.startswith(prefix):
        value = value[len(prefix) :]
    return hex_to_bytes(value, error_cls)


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


class MlDsa44PrivateKey(PrivateKeyBase):
    """ML-DSA-44 private key (32-byte FIPS 204 seed ``ξ`` representation)."""

    LENGTH = 32
    SLIP_0010_SEED = "ML-DSA-44 seed"
    __slots__ = ("_backend_key", "_public_key_bytes", "_seed")

    def __init__(self, seed: bytes) -> None:
        if not isinstance(seed, bytes | bytearray | memoryview):
            raise InvalidKeyError(f"ML-DSA-44 private key must be bytes, got {type(seed).__name__}")
        raw = bytes(seed)
        if len(raw) != MlDsa44PrivateKey.LENGTH:
            raise InvalidKeyError(
                f"ML-DSA-44 private key must be {MlDsa44PrivateKey.LENGTH} bytes, got {len(raw)}"
            )
        self._seed = raw
        self._backend_key: mldsa.MLDSA44PrivateKey | None = None
        self._public_key_bytes: bytes | None = None

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MlDsa44PrivateKey):
            return NotImplemented
        return hmac.compare_digest(self._seed, other._seed)

    def _variant(self) -> PrivateKeyVariant:
        return PrivateKeyVariant.ML_DSA_44

    def _get_backend_key(self) -> mldsa.MLDSA44PrivateKey:
        if self._backend_key is None:
            _require_mldsa_support()
            try:
                self._backend_key = mldsa.MLDSA44PrivateKey.from_seed_bytes(self._seed)
            except UnsupportedAlgorithm as exc:
                raise _unsupported_error() from exc
        return self._backend_key

    @classmethod
    def generate(cls) -> MlDsa44PrivateKey:
        _require_mldsa_support()
        try:
            backend_key = mldsa.MLDSA44PrivateKey.generate()
        except UnsupportedAlgorithm as exc:
            raise _unsupported_error() from exc
        key = cls(backend_key.private_bytes_raw())
        key._backend_key = backend_key
        key._public_key_bytes = backend_key.public_key().public_bytes_raw()
        return key

    @classmethod
    def from_str(cls, value: str, strict: bool | None = None) -> MlDsa44PrivateKey:
        return cls.from_hex(value, strict)

    @classmethod
    def from_hex(cls, value: str | bytes, strict: bool | None = None) -> MlDsa44PrivateKey:
        if strict and isinstance(value, str) and not value.startswith(f"{PRIVATE_KEY_PREFIX}0x"):
            raise InvalidKeyError("Invalid HexString input. Must be AIP-80 compliant string.")
        raw = parse_hex_input(value, PrivateKeyVariant.ML_DSA_44, strict)
        return cls(raw)

    @classmethod
    def from_derivation_path_inner(cls, path: str, seed: bytes) -> MlDsa44PrivateKey:
        """Derive from a hardened SLIP-0010-style path and a raw seed.

        The master key is ``HMAC-SHA512("ML-DSA-44 seed", seed)`` and the
        32-byte ML-DSA-44 seed ``ξ`` is the final derived key ``k_d`` directly
        (no bytes from the chain code).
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
    def from_derivation_path(cls, path: str, mnemonic: str) -> MlDsa44PrivateKey:
        """Derive from a BIP-39 English mnemonic phrase and a hardened Aptos BIP-44 path."""
        normalized_mnemonic = " ".join(mnemonic.split()).lower()
        if not Bip39MnemonicValidator(Bip39Languages.ENGLISH).IsValid(normalized_mnemonic):
            raise InvalidMnemonicError("Invalid BIP-39 mnemonic phrase")
        _validate_aptos_derivation_path(path)
        seed = Bip39SeedGenerator(normalized_mnemonic, Bip39Languages.ENGLISH).Generate()
        return cls.from_derivation_path_inner(path, seed)

    def hex(self) -> str:
        return f"0x{self._seed.hex()}"

    def public_key(self) -> MlDsa44PublicKey:
        if self._public_key_bytes is None:
            self._public_key_bytes = self._get_backend_key().public_key().public_bytes_raw()
        return MlDsa44PublicKey(self._public_key_bytes)

    def sign(self, data: bytes) -> MlDsa44Signature:
        signature = bytes(self._get_backend_key().sign(data, context=None))
        return MlDsa44Signature(signature)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> MlDsa44PrivateKey:
        return cls(deserializer.to_bytes())

    def serialize(self, serializer: Serializer) -> None:
        serializer.to_bytes(self._seed)


class MlDsa44PublicKey(PublicKeyBase):
    """ML-DSA-44 public key (1,312 bytes)."""

    LENGTH = 1312
    __slots__ = ("_raw",)

    def __init__(self, raw: bytes) -> None:
        if not isinstance(raw, bytes | bytearray | memoryview):
            raise InvalidKeyError(f"ML-DSA-44 public key must be bytes, got {type(raw).__name__}")
        raw_bytes = bytes(raw)
        if len(raw_bytes) != MlDsa44PublicKey.LENGTH:
            raise InvalidKeyError(
                f"ML-DSA-44 public key must be "
                f"{MlDsa44PublicKey.LENGTH} bytes, got {len(raw_bytes)}"
            )
        self._raw = raw_bytes

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MlDsa44PublicKey):
            return NotImplemented
        return self._raw == other._raw

    def __hash__(self) -> int:
        return hash(self._raw)

    def __str__(self) -> str:
        return f"0x{self._raw.hex()}"

    @classmethod
    def from_str(cls, value: str) -> MlDsa44PublicKey:
        """Parse strict hex, optionally prefixed with ``ml-dsa-44-pub-`` (AIP-80)."""
        return cls(_parse_prefixed_hex(value, PUBLIC_KEY_PREFIX, InvalidKeyError))

    def aip80(self) -> str:
        """The AIP-80 string: ``ml-dsa-44-pub-0x<hex>``."""
        return f"{PUBLIC_KEY_PREFIX}{self}"

    def to_crypto_bytes(self) -> bytes:
        return self._raw

    def verify(self, data: bytes, signature: SignatureBase) -> bool:
        if not isinstance(signature, MlDsa44Signature):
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
    def deserialize(cls, deserializer: Deserializer) -> MlDsa44PublicKey:
        return cls(deserializer.to_bytes())

    def serialize(self, serializer: Serializer) -> None:
        serializer.to_bytes(self._raw)


class MlDsa44Signature(SignatureBase):
    """ML-DSA-44 signature (2,420 bytes)."""

    LENGTH = 2420
    __slots__ = ("_signature",)

    def __init__(self, signature: bytes) -> None:
        if not isinstance(signature, bytes | bytearray | memoryview):
            raise InvalidSignatureError(
                f"ML-DSA-44 signature must be bytes, got {type(signature).__name__}"
            )
        sig_bytes = bytes(signature)
        if len(sig_bytes) != MlDsa44Signature.LENGTH:
            raise InvalidSignatureError(
                f"ML-DSA-44 signature must be {MlDsa44Signature.LENGTH} bytes, got {len(sig_bytes)}"
            )
        self._signature = sig_bytes

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MlDsa44Signature):
            return NotImplemented
        return self._signature == other._signature

    def __hash__(self) -> int:
        return hash(self._signature)

    def __str__(self) -> str:
        return f"0x{self._signature.hex()}"

    def data(self) -> bytes:
        return self._signature

    @classmethod
    def from_str(cls, value: str) -> MlDsa44Signature:
        """Parse strict hex, optionally prefixed with ``ml-dsa-44-sig-`` (AIP-80)."""
        return cls(_parse_prefixed_hex(value, SIGNATURE_PREFIX, InvalidSignatureError))

    def aip80(self) -> str:
        """The AIP-80 string: ``ml-dsa-44-sig-0x<hex>``."""
        return f"{SIGNATURE_PREFIX}{self}"

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> MlDsa44Signature:
        return cls(deserializer.to_bytes())

    def serialize(self, serializer: Serializer) -> None:
        serializer.to_bytes(self._signature)
