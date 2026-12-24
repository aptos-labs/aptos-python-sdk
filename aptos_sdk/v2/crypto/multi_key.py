"""MultiKey (K-of-N, mixed key types) public keys and signatures.

Mirrors aptos-core ``types/src/transaction/authenticator.rs``:

* ``MultiKey { public_keys: Vec<AnyPublicKey>, signatures_required: u8 }``
  (BCS: ``ULEB128(n) || AnyPublicKey * n || u8``). The authentication key is
  ``sha3_256(BCS(MultiKey) || 0x03)``.
* The signature half of ``MultiKeyAuthenticator``:
  ``signatures: Vec<AnySignature>, signatures_bitmap: aptos_bitvec::BitVec``
  (BCS: ``ULEB128(k) || AnySignature * k || ULEB128(m) || m bitmap bytes``).
  ``BitVec`` sets bit ``i`` as ``0b1000_0000 >> (i % 8)`` of byte ``i // 8``
  (MSB first). aptos-core builds it with ``BitVec::with_num_bits(n)``, i.e.
  ``ceil(n / 8)`` bytes, which is what this module produces; up to 4 bytes
  (the 32-key maximum; the TypeScript SDK always emits 4) are accepted when
  decoding, and the original length is kept so re-serialization is
  byte-identical.

Signatures are matched to keys by walking the set bits of the bitmap in
ascending order, so ``signatures[j]`` belongs to the ``j``-th set bit.
"""

from __future__ import annotations

from collections.abc import Iterable, Sequence
from typing import TYPE_CHECKING

from ..bcs import Deserializer, Serializer
from ..errors import (
    BcsDeserializationError,
    InvalidKeyError,
    InvalidSignatureError,
    TransactionTooLargeError,
)
from ..types.account_address import AccountAddress
from .ed25519 import Ed25519Signature
from .keys import PublicKey, Signature
from .ml_dsa_44 import MlDsa44Signature
from .secp256k1 import Secp256k1Signature
from .single_key import AnyPublicKey, AnyPublicKeyVariant, AnySignature, AnySignatureVariant
from .slh_dsa_sha2_128s import SlhDsaSha2128sSignature

if TYPE_CHECKING:
    from .authentication_key import AuthenticationKey

#: Maximum number of public keys in a MultiKey (aptos-core ``MAX_NUM_OF_SIGS``).
MAX_NUM_OF_KEYS = 32
#: Maximum bitmap length in bytes (``ceil(MAX_NUM_OF_KEYS / 8)``).
MAX_BITMAP_LEN = (MAX_NUM_OF_KEYS + 7) // 8

# AnyPublicKey variant -> AnySignature variant it verifies.
_SIGNATURE_VARIANT_FOR_KEY: dict[int, int] = {
    AnyPublicKeyVariant.ED25519: AnySignatureVariant.ED25519,
    AnyPublicKeyVariant.SECP256K1: AnySignatureVariant.SECP256K1,
    AnyPublicKeyVariant.SLH_DSA_SHA2_128S: AnySignatureVariant.SLH_DSA_SHA2_128S,
    AnyPublicKeyVariant.ML_DSA_44: AnySignatureVariant.ML_DSA_44,
}


def bitmap_num_bytes(num_keys: int) -> int:
    """Bitmap length aptos-core uses for ``num_keys`` keys (``ceil(num_keys / 8)``)."""
    return (num_keys + 7) // 8


def create_bitmap(indices: Iterable[int], num_keys: int) -> bytes:
    """Build a ``ceil(num_keys / 8)``-byte MSB-first bitmap with ``indices`` set.

    Raises :class:`InvalidSignatureError` for an index outside ``[0, num_keys)``
    or a duplicate index.
    """
    if not 1 <= num_keys <= MAX_NUM_OF_KEYS:
        raise InvalidSignatureError(
            f"Number of keys must be between 1 and {MAX_NUM_OF_KEYS}, got {num_keys}"
        )
    bitmap = bytearray(bitmap_num_bytes(num_keys))
    for index in indices:
        if isinstance(index, bool) or not isinstance(index, int):
            raise InvalidSignatureError(f"Signer index must be an int, got {index!r}")
        if not 0 <= index < num_keys:
            raise InvalidSignatureError(
                f"Signer index {index} is out of range for {num_keys} public keys"
            )
        mask = 0x80 >> (index % 8)
        if bitmap[index // 8] & mask:
            raise InvalidSignatureError(f"Duplicate signer index {index}")
        bitmap[index // 8] |= mask
    return bytes(bitmap)


def bitmap_indices(bitmap: bytes) -> list[int]:
    """Return the set bit positions of an MSB-first bitmap in ascending order."""
    return [
        byte_index * 8 + bit
        for byte_index, byte in enumerate(bitmap)
        for bit in range(8)
        if byte & (0x80 >> bit)
    ]


#: aptos-core ``max_transaction_size_in_bytes`` (64 KiB).
MAX_TRANSACTION_SIZE_IN_BYTES = 64 * 1024

# Lower bound on the BCS size of any RawTransaction, ignoring the payload body:
# sender (32) + sequence number (8) + payload variant (1) + max gas (8) +
# gas unit price (8) + expiration (8) + chain id (1).
_MIN_RAW_TRANSACTION_LEN = 32 + 8 + 1 + 8 + 8 + 8 + 1
# TransactionAuthenticator variant + AccountAuthenticator::MultiKey variant.
_AUTHENTICATOR_TAGS_LEN = 2


def _uleb128_len(value: int) -> int:
    length = 1
    while value >= 0x80:
        value >>= 7
        length += 1
    return length


def simulation_signature(public_key: AnyPublicKey) -> AnySignature:
    """An all-zero signature of the right scheme and size for ``public_key``.

    Used for transaction simulation: the node skips signature checks there,
    but charges gas by transaction size, so the placeholder must have the
    real length (2,420 bytes for ML-DSA-44; 7,856 bytes for SLH-DSA-SHA2-128s).
    """
    match public_key.variant:
        case AnyPublicKeyVariant.ED25519:
            return AnySignature(Ed25519Signature(b"\x00" * Ed25519Signature.LENGTH))
        case AnyPublicKeyVariant.SECP256K1:
            return AnySignature(Secp256k1Signature(b"\x00" * Secp256k1Signature.LENGTH))
        case AnyPublicKeyVariant.SLH_DSA_SHA2_128S:
            return AnySignature(SlhDsaSha2128sSignature(b"\x00" * SlhDsaSha2128sSignature.LENGTH))
        case AnyPublicKeyVariant.ML_DSA_44:
            return AnySignature(MlDsa44Signature(b"\x00" * MlDsa44Signature.LENGTH))
    raise InvalidKeyError(f"Unsupported AnyPublicKey variant: {public_key.variant}")


def _signer_size_rank(variant: int) -> int:
    """Order signer variants from smallest signature size to largest."""
    if variant == AnyPublicKeyVariant.SLH_DSA_SHA2_128S:
        return 2
    if variant == AnyPublicKeyVariant.ML_DSA_44:
        return 1
    return 0


def signed_transaction_size_lower_bound(
    public_key: MultiKeyPublicKey, indices: Sequence[int]
) -> int:
    """Smallest possible signed-transaction size for this signer set.

    Counts the fixed RawTransaction fields (no payload body), the
    authenticator tags, ``BCS(MultiKey)`` and the exact BCS size of a
    MultiKey signature from the keys at ``indices``.
    """
    num_keys = len(public_key.public_keys)
    create_bitmap(indices, num_keys)  # validates the indices
    bitmap_len = bitmap_num_bytes(num_keys)
    sig_len = _uleb128_len(len(indices)) + _uleb128_len(bitmap_len) + bitmap_len
    for index in indices:
        ser = Serializer()
        simulation_signature(public_key.public_keys[index]).serialize(ser)
        sig_len += len(ser.output())
    return (
        _MIN_RAW_TRANSACTION_LEN
        + _AUTHENTICATOR_TAGS_LEN
        + len(public_key.to_crypto_bytes())
        + sig_len
    )


def ensure_fits_max_transaction_size(public_key: MultiKeyPublicKey, indices: Sequence[int]) -> None:
    """Raise :class:`TransactionTooLargeError` if signing with ``indices`` can never fit.

    Call before signing: large post-quantum signatures (2,420 B for ML-DSA-44,
    7,856 B for SLH-DSA-SHA2-128s) can exceed the 64 KiB transaction cap.
    """
    lower_bound = signed_transaction_size_lower_bound(public_key, indices)
    if lower_bound > MAX_TRANSACTION_SIZE_IN_BYTES:
        num_mldsa = sum(
            1 for i in indices if public_key.public_keys[i].variant == AnyPublicKeyVariant.ML_DSA_44
        )
        num_slh = sum(
            1
            for i in indices
            if public_key.public_keys[i].variant == AnyPublicKeyVariant.SLH_DSA_SHA2_128S
        )
        parts: list[str] = []
        if num_mldsa:
            parts.append(f"{num_mldsa} ML-DSA-44")
        if num_slh:
            parts.append(f"{num_slh} SLH-DSA-SHA2-128s")
        breakdown = f" ({', '.join(parts)})" if parts else ""
        raise TransactionTooLargeError(
            lower_bound,
            MAX_TRANSACTION_SIZE_IN_BYTES,
            f"MultiKey signature from {len(indices)} signer(s){breakdown}",
        )


def preferred_signer_indices(public_key: MultiKeyPublicKey, available: Iterable[int]) -> list[int]:
    """Pick ``signatures_required`` of the ``available`` key indices, ascending.

    Keys with smaller signatures are preferred (Ed25519 / Secp256k1, then
    ML-DSA-44, then SLH-DSA-SHA2-128s), then the lowest index. Raises
    :class:`InvalidKeyError` if too few indices are available.
    """
    candidates = sorted(
        set(available),
        key=lambda i: (
            _signer_size_rank(public_key.public_keys[i].variant),
            i,
        ),
    )
    required = public_key.signatures_required
    if len(candidates) < required:
        raise InvalidKeyError(
            f"Not enough signers: {len(candidates)} available, {required} required"
        )
    return sorted(candidates[:required])


def _check_no_trailing(deserializer: Deserializer, what: str) -> None:
    if deserializer.remaining() != 0:
        raise BcsDeserializationError(
            f"{deserializer.remaining()} unexpected trailing byte(s) after {what}"
        )


class MultiKeyPublicKey(PublicKey):
    """A K-of-N public key whose members may be any supported key type.

    Members are stored as :class:`AnyPublicKey` (raw keys are wrapped), so an
    Ed25519 member uses the SingleKey encoding, not the legacy Ed25519 one.
    """

    __slots__ = ("_public_keys", "_signatures_required")

    _public_keys: tuple[AnyPublicKey, ...]
    _signatures_required: int

    def __init__(self, public_keys: Sequence[PublicKey], signatures_required: int) -> None:
        keys = tuple(pk if isinstance(pk, AnyPublicKey) else AnyPublicKey(pk) for pk in public_keys)
        if not keys:
            raise InvalidKeyError("MultiKey requires at least one public key")
        if len(keys) > MAX_NUM_OF_KEYS:
            raise InvalidKeyError(
                f"MultiKey supports at most {MAX_NUM_OF_KEYS} public keys, got {len(keys)}"
            )
        if isinstance(signatures_required, bool) or not isinstance(signatures_required, int):
            raise InvalidKeyError("signatures_required must be an int")
        if signatures_required < 1:
            raise InvalidKeyError("The number of required signatures must be at least 1")
        if signatures_required > len(keys):
            raise InvalidKeyError(
                f"The number of required signatures ({signatures_required}) exceeds the "
                f"number of public keys ({len(keys)})"
            )
        self._public_keys = keys
        self._signatures_required = signatures_required

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MultiKeyPublicKey):
            return NotImplemented
        return (
            self._signatures_required == other._signatures_required
            and self._public_keys == other._public_keys
        )

    def __hash__(self) -> int:
        return hash(self.to_crypto_bytes())

    def __str__(self) -> str:
        return f"0x{self.to_crypto_bytes().hex()}"

    def __repr__(self) -> str:
        return f"MultiKeyPublicKey({self._signatures_required}-of-{len(self._public_keys)})"

    @property
    def public_keys(self) -> tuple[AnyPublicKey, ...]:
        return self._public_keys

    @property
    def signatures_required(self) -> int:
        return self._signatures_required

    @property
    def threshold(self) -> int:
        """Alias of :attr:`signatures_required`."""
        return self._signatures_required

    def __len__(self) -> int:
        return len(self._public_keys)

    def get_index(self, public_key: PublicKey) -> int:
        """Index of ``public_key`` (raw or :class:`AnyPublicKey`) in this MultiKey."""
        target = public_key if isinstance(public_key, AnyPublicKey) else AnyPublicKey(public_key)
        for index, candidate in enumerate(self._public_keys):
            if candidate == target:
                return index
        raise InvalidKeyError(f"Public key {public_key} is not part of this MultiKey")

    def to_crypto_bytes(self) -> bytes:
        ser = Serializer()
        self.serialize(ser)
        return ser.output()

    def auth_key(self) -> AuthenticationKey:
        """The authentication key: ``sha3_256(BCS(self) || 0x03)``."""
        from .authentication_key import AuthenticationKey

        return AuthenticationKey.from_public_key(self)

    def account_address(self) -> AccountAddress:
        """The account address derived from :meth:`auth_key`."""
        return self.auth_key().account_address()

    def simulation_signature(self, indices: Sequence[int] | None = None) -> MultiKeySignature:
        """Zero signatures of the correct size per key type, for simulation.

        ``indices`` defaults to :func:`preferred_signer_indices` over all keys.
        """
        if indices is None:
            indices = preferred_signer_indices(self, range(len(self._public_keys)))
        create_bitmap(indices, len(self._public_keys))  # validates the indices
        return MultiKeySignature.from_indexed(
            [(i, simulation_signature(self._public_keys[i])) for i in indices],
            len(self._public_keys),
        )

    def check_signature(self, signature: MultiKeySignature) -> None:
        """Raise :class:`InvalidSignatureError` if ``signature`` cannot belong to this key.

        Checks, without any cryptography, what aptos-core's
        ``MultiKeyAuthenticator::to_single_key_authenticators`` checks (every
        signer index is a key index, at least ``signatures_required``
        signatures) plus that each signature's scheme matches its key's.
        """
        indices = signature.indices()
        if indices[-1] >= len(self._public_keys):
            raise InvalidSignatureError(
                f"Signer index {indices[-1]} is out of range for "
                f"{len(self._public_keys)} public keys"
            )
        if len(indices) < self._signatures_required:
            raise InvalidSignatureError(
                f"Not enough signatures: {len(indices)} < {self._signatures_required} required"
            )
        for index, sig in zip(indices, signature.signatures, strict=True):
            expected = _SIGNATURE_VARIANT_FOR_KEY.get(self._public_keys[index].variant)
            if sig.variant != expected:
                raise InvalidSignatureError(
                    f"Signature for index {index} has variant {sig.variant}, which does not "
                    f"match public key variant {self._public_keys[index].variant}"
                )

    def verify(self, data: bytes, signature: Signature) -> bool:
        """Verify a :class:`MultiKeySignature` (K-of-N) over ``data``."""
        if not isinstance(signature, MultiKeySignature):
            return False
        try:
            self.check_signature(signature)
        except InvalidSignatureError:
            return False
        return all(
            self._public_keys[index].verify(data, sig)
            for index, sig in zip(signature.indices(), signature.signatures, strict=True)
        )

    @classmethod
    def from_bytes(cls, data: bytes) -> MultiKeyPublicKey:
        """Strictly decode BCS bytes (trailing bytes are rejected)."""
        der = Deserializer(data)
        key = cls.deserialize(der)
        _check_no_trailing(der, "MultiKeyPublicKey")
        return key

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> MultiKeyPublicKey:
        num_keys = deserializer.uleb128()
        if num_keys > MAX_NUM_OF_KEYS:
            raise InvalidKeyError(
                f"MultiKey supports at most {MAX_NUM_OF_KEYS} public keys, got {num_keys}"
            )
        keys = [AnyPublicKey.deserialize(deserializer) for _ in range(num_keys)]
        signatures_required = deserializer.u8()
        return cls(keys, signatures_required)

    def serialize(self, serializer: Serializer) -> None:
        serializer.sequence(list(self._public_keys), Serializer.struct)
        serializer.u8(self._signatures_required)


class MultiKeySignature(Signature):
    """The signatures and signer bitmap of a MultiKey authenticator.

    ``signatures[j]`` is the signature of the key at the ``j``-th set bit of
    ``bitmap`` (ascending). Use :meth:`from_indexed` to build one from
    ``(key_index, signature)`` pairs in any order.
    """

    __slots__ = ("_bitmap", "_signatures")

    _signatures: tuple[AnySignature, ...]
    _bitmap: bytes

    def __init__(self, signatures: Sequence[Signature], bitmap: bytes) -> None:
        sigs = tuple(s if isinstance(s, AnySignature) else AnySignature(s) for s in signatures)
        bitmap = bytes(bitmap)
        if not 1 <= len(bitmap) <= MAX_BITMAP_LEN:
            raise InvalidSignatureError(
                f"MultiKey signature bitmap must be 1 to {MAX_BITMAP_LEN} bytes, got {len(bitmap)}"
            )
        num_set = sum(bin(byte).count("1") for byte in bitmap)
        if num_set == 0:
            raise InvalidSignatureError("MultiKey signature bitmap has no signer set")
        if num_set != len(sigs):
            raise InvalidSignatureError(
                f"MultiKey signature bitmap has {num_set} signer(s) set, "
                f"but {len(sigs)} signature(s) were provided"
            )
        self._signatures = sigs
        self._bitmap = bitmap

    @classmethod
    def from_indexed(
        cls, signatures: Iterable[tuple[int, Signature]], num_keys: int
    ) -> MultiKeySignature:
        """Build from ``(key_index, signature)`` pairs for a ``num_keys``-key MultiKey.

        Pairs may come in any order; they are sorted by index. Duplicate or
        out-of-range indices raise :class:`InvalidSignatureError`. The bitmap
        is ``ceil(num_keys / 8)`` bytes, as aptos-core encodes it.
        """
        pairs = sorted(signatures, key=lambda pair: pair[0])
        bitmap = create_bitmap((index for index, _ in pairs), num_keys)
        return cls([sig for _, sig in pairs], bitmap)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, MultiKeySignature):
            return NotImplemented
        return self._bitmap == other._bitmap and self._signatures == other._signatures

    def __hash__(self) -> int:
        return hash(self.data())

    def __str__(self) -> str:
        return f"0x{self.data().hex()}"

    def __repr__(self) -> str:
        return f"MultiKeySignature(indices={self.indices()})"

    @property
    def signatures(self) -> tuple[AnySignature, ...]:
        return self._signatures

    @property
    def bitmap(self) -> bytes:
        return self._bitmap

    def indices(self) -> list[int]:
        """Signer key indices, ascending, aligned with :attr:`signatures`."""
        return bitmap_indices(self._bitmap)

    def data(self) -> bytes:
        ser = Serializer()
        self.serialize(ser)
        return ser.output()

    @classmethod
    def from_bytes(cls, data: bytes) -> MultiKeySignature:
        """Strictly decode BCS bytes (trailing bytes are rejected)."""
        der = Deserializer(data)
        sig = cls.deserialize(der)
        _check_no_trailing(der, "MultiKeySignature")
        return sig

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> MultiKeySignature:
        num_sigs = deserializer.uleb128()
        if num_sigs > MAX_NUM_OF_KEYS:
            raise InvalidSignatureError(
                f"MultiKey signature supports at most {MAX_NUM_OF_KEYS} signatures, got {num_sigs}"
            )
        sigs = [AnySignature.deserialize(deserializer) for _ in range(num_sigs)]
        bitmap_len = deserializer.uleb128()
        if not 1 <= bitmap_len <= MAX_BITMAP_LEN:
            raise InvalidSignatureError(
                f"MultiKey signature bitmap must be 1 to {MAX_BITMAP_LEN} bytes, got {bitmap_len}"
            )
        bitmap = deserializer.fixed_bytes(bitmap_len)
        return cls(sigs, bitmap)

    def serialize(self, serializer: Serializer) -> None:
        serializer.sequence(list(self._signatures), Serializer.struct)
        serializer.to_bytes(self._bitmap)


# Alias matching the aptos-core / TypeScript SDK type name.
MultiKey = MultiKeyPublicKey
