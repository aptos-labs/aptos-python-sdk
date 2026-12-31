"""Abstract base classes for cryptographic keys and signatures."""

from __future__ import annotations

import logging
import re
from abc import ABC, abstractmethod
from enum import Enum

from ..bcs import Deserializer, Serializer
from ..errors import CryptoError, InvalidKeyError

logger = logging.getLogger(__name__)

_HEX_DIGITS = re.compile(r"[0-9a-fA-F]*")


class PrivateKeyVariant(Enum):
    ED25519 = "ed25519"
    SECP256K1 = "secp256k1"
    SLH_DSA_SHA2_128S = "slh-dsa-sha2-128s"
    ML_DSA_44 = "ml-dsa-44"


AIP80_PREFIXES: dict[PrivateKeyVariant, str] = {
    PrivateKeyVariant.ED25519: "ed25519-priv-",
    PrivateKeyVariant.SECP256K1: "secp256k1-priv-",
    PrivateKeyVariant.SLH_DSA_SHA2_128S: "slh-dsa-sha2-128s-priv-",
    PrivateKeyVariant.ML_DSA_44: "ml-dsa-44-priv-",
}


class PrivateKey(ABC):
    """Abstract base class for private keys."""

    @abstractmethod
    def hex(self) -> str: ...

    @abstractmethod
    def public_key(self) -> PublicKey: ...

    @abstractmethod
    def sign(self, data: bytes) -> Signature: ...

    @abstractmethod
    def serialize(self, serializer: Serializer) -> None: ...

    @classmethod
    @abstractmethod
    def deserialize(cls, deserializer: Deserializer) -> PrivateKey: ...

    def aip80(self) -> str:
        return format_private_key(self.hex(), self._variant())

    def __str__(self) -> str:
        # Never render key material implicitly (logs, f-strings, tracebacks,
        # debuggers). Use the explicit ``aip80()`` / ``hex()`` accessors to
        # obtain the secret.
        return f"{type(self).__name__}(<redacted>)"

    def __repr__(self) -> str:
        return self.__str__()

    @abstractmethod
    def _variant(self) -> PrivateKeyVariant: ...


class PublicKey(ABC):
    """Abstract base class for public keys."""

    @abstractmethod
    def to_crypto_bytes(self) -> bytes: ...

    @abstractmethod
    def verify(self, data: bytes, signature: Signature) -> bool: ...

    @abstractmethod
    def serialize(self, serializer: Serializer) -> None: ...

    @classmethod
    @abstractmethod
    def deserialize(cls, deserializer: Deserializer) -> PublicKey: ...


class Signature(ABC):
    """Abstract base class for signatures."""

    @abstractmethod
    def data(self) -> bytes: ...

    @abstractmethod
    def serialize(self, serializer: Serializer) -> None: ...

    @classmethod
    @abstractmethod
    def deserialize(cls, deserializer: Deserializer) -> Signature: ...


# --- AIP-80 helpers ---


def format_private_key(key_hex: str, variant: PrivateKeyVariant) -> str:
    prefix = AIP80_PREFIXES[variant]
    if key_hex.startswith(prefix):
        return key_hex
    return f"{prefix}{key_hex}"


def hex_to_bytes(value: str, error_cls: type[CryptoError] = InvalidKeyError) -> bytes:
    """Strictly decode a hex string with an optional ``0x`` prefix.

    Unlike :meth:`bytes.fromhex`, this rejects whitespace (leading, trailing,
    or between bytes), odd lengths, and any non-hex character, raising
    ``error_cls`` (an SDK :class:`~aptos_sdk_v2.errors.CryptoError`) instead
    of a bare ``ValueError``.
    """
    if not isinstance(value, str):
        raise error_cls("Hex input must be a string.")
    digits = value[2:] if value.startswith("0x") else value
    if len(digits) % 2 != 0 or _HEX_DIGITS.fullmatch(digits) is None:
        raise error_cls("Invalid hex string: expected an even number of hex digits.")
    return bytes.fromhex(digits)


def parse_hex_input(
    value: str | bytes,
    variant: PrivateKeyVariant,
    strict: bool | None = None,
) -> bytes:
    """Parse a hex string, bytes, or AIP-80 compliant string to raw key bytes.

    ``strict=True`` requires an AIP-80 string (raw bytes or plain hex are
    rejected); ``strict=None`` (default) accepts plain hex but logs a
    recommendation to use AIP-80; ``strict=False`` accepts plain hex silently.
    Raw ``bytes`` are accepted unless ``strict=True``.
    """
    prefix = AIP80_PREFIXES[variant]

    if isinstance(value, bytes):
        if strict:
            raise InvalidKeyError(
                "Invalid HexString input. Must be AIP-80 compliant string, got raw bytes."
            )
        return value

    if isinstance(value, str):
        if value.startswith(prefix):
            return hex_to_bytes(value[len(prefix) :])
        if strict:
            raise InvalidKeyError("Invalid HexString input. Must be AIP-80 compliant string.")
        if strict is None:
            logger.warning(
                "It is recommended that private keys are AIP-80 compliant "
                "(https://github.com/aptos-foundation/AIPs/blob/main/aips/aip-80.md)."
            )
        return hex_to_bytes(value)

    raise TypeError("Input value must be a string or bytes.")
