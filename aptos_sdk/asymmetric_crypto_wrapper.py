# Copyright © Aptos Foundation
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

from typing import List, Optional, Tuple

from . import asymmetric_crypto, ed25519, ml_dsa_44, secp256k1_ecdsa, slh_dsa_sha2_128s
from .bcs import Deserializer, Serializer
from .errors import DeserializationError, InvalidKeyError, InvalidTypeError


class PublicKey(asymmetric_crypto.PublicKey):
    """``AnyPublicKey``: a public key tagged with its scheme, used by SingleKey and MultiKey."""

    ED25519: int = 0
    SECP256K1_ECDSA: int = 1
    # Variants 2-4 (secp256r1, keyless, federated keyless) are not supported by this SDK.
    SLH_DSA_SHA2_128S: int = 5
    ML_DSA_44: int = 6

    variant: int
    public_key: asymmetric_crypto.PublicKey

    def __init__(self, public_key: asymmetric_crypto.PublicKey):
        if isinstance(public_key, ed25519.PublicKey):
            self.variant = PublicKey.ED25519
        elif isinstance(public_key, secp256k1_ecdsa.PublicKey):
            self.variant = PublicKey.SECP256K1_ECDSA
        elif isinstance(public_key, slh_dsa_sha2_128s.PublicKey):
            self.variant = PublicKey.SLH_DSA_SHA2_128S
        elif isinstance(public_key, ml_dsa_44.PublicKey):
            self.variant = PublicKey.ML_DSA_44
        else:
            raise NotImplementedError()
        self.public_key = public_key

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, PublicKey):
            return NotImplemented
        return self.variant == other.variant and self.public_key == other.public_key

    def __str__(self) -> str:
        return str(self.public_key)

    def to_crypto_bytes(self) -> bytes:
        ser = Serializer()
        self.serialize(ser)
        return ser.output()

    def verify(self, data: bytes, signature: asymmetric_crypto.Signature) -> bool:
        # Accept both a wrapped ``AnySignature`` and the raw inner signature.
        inner = signature.signature if isinstance(signature, Signature) else signature
        return self.public_key.verify(data, inner)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> PublicKey:
        variant = deserializer.uleb128()

        if variant == PublicKey.ED25519:
            public_key: asymmetric_crypto.PublicKey = ed25519.PublicKey.deserialize(deserializer)
        elif variant == PublicKey.SECP256K1_ECDSA:
            public_key = secp256k1_ecdsa.PublicKey.deserialize(deserializer)
        elif variant == PublicKey.SLH_DSA_SHA2_128S:
            public_key = slh_dsa_sha2_128s.PublicKey.deserialize(deserializer)
        elif variant == PublicKey.ML_DSA_44:
            public_key = ml_dsa_44.PublicKey.deserialize(deserializer)
        else:
            raise InvalidTypeError(f"Invalid type: {variant}")

        return cls(public_key)

    def serialize(self, serializer: Serializer):
        serializer.uleb128(self.variant)
        serializer.struct(self.public_key)


class Signature(asymmetric_crypto.Signature):
    """``AnySignature``: a signature tagged with its scheme, used by SingleKey and MultiKey."""

    ED25519: int = 0
    SECP256K1_ECDSA: int = 1
    # Variants 2-3 (WebAuthn, keyless) are not supported by this SDK.
    SLH_DSA_SHA2_128S: int = 4
    ML_DSA_44: int = 5

    variant: int
    signature: asymmetric_crypto.Signature

    def __init__(self, signature: asymmetric_crypto.Signature):
        if isinstance(signature, ed25519.Signature):
            self.variant = Signature.ED25519
        elif isinstance(signature, secp256k1_ecdsa.Signature):
            self.variant = Signature.SECP256K1_ECDSA
        elif isinstance(signature, slh_dsa_sha2_128s.Signature):
            self.variant = Signature.SLH_DSA_SHA2_128S
        elif isinstance(signature, ml_dsa_44.Signature):
            self.variant = Signature.ML_DSA_44
        else:
            raise NotImplementedError()
        self.signature = signature

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Signature):
            return NotImplemented
        return self.variant == other.variant and self.signature == other.signature

    def __str__(self) -> str:
        return str(self.signature)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> Signature:
        variant = deserializer.uleb128()

        if variant == Signature.ED25519:
            signature: asymmetric_crypto.Signature = ed25519.Signature.deserialize(deserializer)
        elif variant == Signature.SECP256K1_ECDSA:
            signature = secp256k1_ecdsa.Signature.deserialize(deserializer)
        elif variant == Signature.SLH_DSA_SHA2_128S:
            signature = slh_dsa_sha2_128s.Signature.deserialize(deserializer)
        elif variant == Signature.ML_DSA_44:
            signature = ml_dsa_44.Signature.deserialize(deserializer)
        else:
            raise InvalidTypeError(f"Invalid type: {variant}")

        return cls(signature)

    def serialize(self, serializer: Serializer):
        serializer.uleb128(self.variant)
        serializer.struct(self.signature)


class MultiPublicKey(asymmetric_crypto.PublicKey):
    """
    ``MultiKey``: a K-of-N key whose members may mix schemes (authentication scheme 3).

    Matches aptos-core ``MultiKey::new``: 1 to 32 keys and ``0 < threshold <= n``, so a
    1-of-1 MultiKey is valid. Invalid counts raise :class:`~aptos_sdk.errors.InvalidKeyError`
    (also a ``ValueError``).
    """

    keys: List[PublicKey]
    threshold: int

    MIN_KEYS = 1
    MAX_KEYS = 32
    MIN_THRESHOLD = 1

    def __init__(self, keys: List[asymmetric_crypto.PublicKey], threshold: int):
        if not (self.MIN_KEYS <= len(keys) <= self.MAX_KEYS):
            raise InvalidKeyError(f"Must have between {self.MIN_KEYS} and {self.MAX_KEYS} keys.")
        if (
            isinstance(threshold, bool)
            or not isinstance(threshold, int)
            or not (self.MIN_THRESHOLD <= threshold <= len(keys))
        ):
            raise InvalidKeyError(
                f"Threshold must be between {self.MIN_THRESHOLD} and {len(keys)}."
            )

        # Ensure keys are wrapped
        self.keys = []
        for key in keys:
            if isinstance(key, PublicKey):
                self.keys.append(key)
            else:
                self.keys.append(PublicKey(key))

        self.threshold = threshold

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MultiPublicKey):
            return NotImplemented
        return self.threshold == other.threshold and self.keys == other.keys

    def __str__(self) -> str:
        return f"{self.threshold}-of-{len(self.keys)} Multi key"

    def get_index(self, public_key: asymmetric_crypto.PublicKey) -> int:
        """
        Return the index of ``public_key`` (raw or wrapped) in this MultiKey.

        :param public_key: The member key to look up.
        :return: Its index in :attr:`keys`.
        """
        target = public_key if isinstance(public_key, PublicKey) else PublicKey(public_key)
        for index, key in enumerate(self.keys):
            if key == target:
                return index
        raise ValueError(f"Public key {public_key} is not part of this MultiKey")

    def verify(self, data: bytes, signature: asymmetric_crypto.Signature) -> bool:
        """
        Verify a K-of-N :class:`MultiSignature` over ``data``.

        Returns ``False`` for a wrong signature type, too few signatures, an out-of-range
        signer index, or a signature that does not verify. Raises ``ImportError`` (rather
        than reporting ``False``) when an SLH-DSA-SHA2-128s member needs the missing
        optional ``pqcrypto`` backend, as SingleKey verification does.
        """
        if not isinstance(signature, MultiSignature):
            return False
        try:
            if self.threshold > len(signature.signatures):
                return False
            for idx, member_signature in signature.signatures:
                if len(self.keys) <= idx:
                    return False
                if not self.keys[idx].verify(data, member_signature):
                    return False
        except (ImportError, RuntimeError):
            # A missing optional or OpenSSL backend is a configuration error, not a bad signature.
            raise
        except Exception:
            return False
        return True

    @classmethod
    def from_crypto_bytes(cls, indata: bytes) -> MultiPublicKey:
        deserializer = Deserializer(indata)
        return deserializer.struct(MultiPublicKey)

    def to_crypto_bytes(self) -> bytes:
        serializer = Serializer()
        serializer.struct(self)
        return serializer.output()

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> MultiPublicKey:
        keys = deserializer.sequence(PublicKey.deserialize)
        threshold = deserializer.u8()
        return cls(keys, threshold)

    def serialize(self, serializer: Serializer):
        serializer.sequence(self.keys, Serializer.struct)
        serializer.u8(self.threshold)


class MultiSignature(asymmetric_crypto.Signature):
    """
    The signature half of a MultiKey authenticator.

    BCS: ``ULEB128(k) || AnySignature * k || ULEB128(m) || m bitmap bytes``. Bit ``i`` of
    the bitmap is ``0x80 >> (i % 8)`` of byte ``i // 8`` (MSB first) and the signatures
    are ordered by ascending signer index. aptos-core sizes the bitmap as
    ``ceil(num_keys / 8)`` bytes; pass ``num_keys`` (or build the signature through
    :class:`~aptos_sdk.authenticator.MultiKeyAuthenticator`, which supplies it) to get
    that length. A deserialized signature keeps its original bitmap length (1 to 4
    bytes) so it re-serializes byte for byte.
    """

    signatures: List[Tuple[int, Signature]]
    bitmap_len: Optional[int]
    #: Maximum number of keys (and so the exclusive bound on signer indices).
    MAX_SIGNATURES: int = 32
    MAX_BITMAP_LEN: int = (MAX_SIGNATURES + 7) // 8

    def __init__(
        self,
        signatures: List[Tuple[int, asymmetric_crypto.Signature]],
        num_keys: Optional[int] = None,
    ):
        if num_keys is not None and not (1 <= num_keys <= self.MAX_SIGNATURES):
            raise ValueError(f"Number of keys must be between 1 and {self.MAX_SIGNATURES}.")
        limit = self.MAX_SIGNATURES if num_keys is None else num_keys
        wrapped: List[Tuple[int, Signature]] = []
        seen = set()
        for index, signature in signatures:
            if isinstance(index, bool) or not isinstance(index, int) or index < 0:
                raise ValueError(f"Invalid signer index: {index!r}")
            if index >= limit:
                raise ValueError("bitmap value exceeds maximum value")
            if index in seen:
                raise ValueError(f"Duplicate signer index: {index}")
            seen.add(index)
            if isinstance(signature, Signature):
                wrapped.append((index, signature))
            else:
                wrapped.append((index, Signature(signature)))
        # Signatures must be ordered by ascending bitmap position.
        wrapped.sort(key=lambda x: x[0])
        self.signatures = wrapped
        self.bitmap_len = None if num_keys is None else (num_keys + 7) // 8

    def __eq__(self, other: object):
        if not isinstance(other, MultiSignature):
            return NotImplemented
        return self.signatures == other.signatures and self.bitmap() == other.bitmap()

    def __str__(self) -> str:
        return f"{self.signatures}"

    def indices(self) -> List[int]:
        """Signer indices, ascending."""
        return [index for index, _ in self.signatures]

    def bitmap(self) -> bytes:
        """The MSB-first signer bitmap as serialized."""
        if self.bitmap_len is not None:
            length = self.bitmap_len
        elif self.signatures:
            # Legacy sizing when the number of keys is unknown.
            length = self.signatures[-1][0] // 8 + 1
        else:
            length = 1
        bitmap = bytearray(length)
        for index, _ in self.signatures:
            bitmap[index // 8] |= 0x80 >> (index % 8)
        return bytes(bitmap)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> MultiSignature:
        signatures = deserializer.sequence(Signature.deserialize)
        bitmap = deserializer.to_bytes()
        if not (1 <= len(bitmap) <= cls.MAX_BITMAP_LEN):
            raise DeserializationError(
                f"MultiKey bitmap must be 1 to {cls.MAX_BITMAP_LEN} bytes, got {len(bitmap)}"
            )
        indices = [
            byte_index * 8 + bit
            for byte_index, byte in enumerate(bitmap)
            for bit in range(8)
            if byte & (0x80 >> bit)
        ]
        if len(indices) != len(signatures):
            raise DeserializationError(
                f"MultiKey bitmap has {len(indices)} signer(s) but {len(signatures)} "
                "signature(s) were provided"
            )
        result = cls(list(zip(indices, signatures)))
        result.bitmap_len = len(bitmap)
        return result

    def serialize(self, serializer: Serializer):
        serializer.sequence([sig for _, sig in self.signatures], Serializer.struct)
        serializer.to_bytes(self.bitmap())


def index_to_bitmap_value(i: int) -> int:
    bit = i % 8
    byte = i // 8
    return (128 >> bit) << (byte * 8)
