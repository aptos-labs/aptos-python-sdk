"""SLH-DSA-SHA2-128s (FIPS 205 / SPHINCS+) cryptography.

Implements the post-quantum scheme added by AIP-137, matching
``aptos-labs/aptos-ts-sdk`` PR #802 and PR #1003:

* public key: 32 bytes (``PK.seed || PK.root``)
* private key: the 48-byte "three seeds" value (``SK.seed || SK.prf || PK.seed``);
  the 64-byte FIPS 205 secret key is ``three_seeds || PK.root``
* signature: 7,856 bytes
* ``AnyPublicKey`` variant 5 and ``AnySignature`` variant 4
* hardened SLIP-0010-style mnemonic derivation (``"SLH-DSA-SHA2-128s seed"``)

Signing and verification are delegated to the optional ``pqcrypto``
dependency. ``pqcrypto`` 1.x is a Rust extension (PyO3, abi3 wheels) built on
Backbone's ``backbone-sphincs`` crate; it is *not* the older PQClean-backed C
bindings. Install it with
``pip install "aptos-sdk[slh-dsa-sha2-128s]"`` (or
``pip install "aptos-sdk-v2[slh-dsa-sha2-128s]"`` for the standalone v2
package). Key handling, BCS (de)serialization, address derivation, and
deriving the public key from the 48-byte seed value only use core SDK
dependencies, so this module can be imported (and on-chain data decoded)
without ``pqcrypto`` installed.

Signatures produced here use the FIPS 205 *hedged* (randomized) variant:
``pqcrypto``'s ``sign`` API does not expose the deterministic variant
(``opt_rand = PK.seed``) used by aptos-core and the shared cross-SDK vector,
so signing the same message twice yields different, equally valid,
signatures. The on-chain verifier accepts both variants (verification is
identical), so this does not affect transaction validity; it only means the
SDK cannot reproduce ``deterministic_signature_hex`` byte-for-byte.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import Any

from bip_utils import Bip39Languages, Bip39MnemonicValidator, Bip39SeedGenerator

from ..bcs import Deserializer, Serializer
from ..errors import InvalidKeyError, InvalidMnemonicError, InvalidSignatureError
from .keys import PrivateKey as PrivateKeyBase
from .keys import PrivateKeyVariant, hex_to_bytes, parse_hex_input
from .keys import PublicKey as PublicKeyBase
from .keys import Signature as SignatureBase

#: Optional AIP-80 prefix for SLH-DSA-SHA2-128s public-key strings.
PUBLIC_KEY_PREFIX = "slh-dsa-sha2-128s-pub-"
#: Optional AIP-80 prefix for SLH-DSA-SHA2-128s signature strings.
SIGNATURE_PREFIX = "slh-dsa-sha2-128s-sig-"

# FIPS 205 parameters for SLH-DSA-SHA2-128s.
_N = 16  # security parameter (bytes)
_WOTS_LEN = 35  # len1 (32) + len2 (3) for w = 16
_XMSS_HEIGHT = 9  # h / d = 63 / 7
_TOP_LAYER = 6  # d - 1
_HARDENED_OFFSET = 0x80000000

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
        pkg = "aptos-sdk" if __name__.startswith("aptos_sdk.") else "aptos-sdk-v2"
        raise ImportError(
            "SLH-DSA-SHA2-128s signing/verification requires the optional "
            "'pqcrypto' dependency. Install it with: "
            f'pip install "{pkg}[slh-dsa-sha2-128s]"'
        ) from exc
    return slh_dsa_sha2_128s


def _parse_prefixed_hex(
    value: str, prefix: str, error_cls: type[InvalidKeyError] | type[InvalidSignatureError]
) -> bytes:
    """Strictly decode hex, optionally preceded by the exact AIP-80 ``prefix``."""
    if isinstance(value, str) and value.startswith(prefix):
        value = value[len(prefix) :]
    return hex_to_bytes(value, error_cls)


def _adrs(layer: int, tree: int, type_: int, word3: int, word4: int, word5: int) -> bytes:
    return (
        layer.to_bytes(4, "big")
        + tree.to_bytes(12, "big")
        + type_.to_bytes(4, "big")
        + word3.to_bytes(4, "big")
        + word4.to_bytes(4, "big")
        + word5.to_bytes(4, "big")
    )


def _compressed_adrs(adrs: bytes) -> bytes:
    # ADRS^c for the SHA2 instantiations (FIPS 205 section 11.2).
    return adrs[3:4] + adrs[8:16] + adrs[19:32]


def _sha2_hash(pk_seed: bytes, adrs: bytes, message: bytes) -> bytes:
    """The F / PRF / H / T_l functions, all SHA-256 truncated to n bytes here."""
    digest = hashlib.sha256(pk_seed + b"\x00" * (64 - _N) + _compressed_adrs(adrs) + message)
    return digest.digest()[:_N]


def _wots_public_key(sk_seed: bytes, pk_seed: bytes, keypair: int) -> bytes:
    chains = bytearray()
    for chain in range(_WOTS_LEN):
        secret = _sha2_hash(
            pk_seed, _adrs(_TOP_LAYER, 0, _ADRS_WOTS_PRF, keypair, chain, 0), sk_seed
        )
        value = secret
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


def _derive_public_key_bytes(three_seeds: bytes) -> bytes:
    """Derive ``PK.seed || PK.root`` (32 bytes) from the 48-byte three-seeds value."""
    sk_seed, pk_seed = three_seeds[:_N], three_seeds[2 * _N : 3 * _N]
    return pk_seed + _xmss_node(sk_seed, pk_seed, 0, _XMSS_HEIGHT)


def _hmac_sha512(key: bytes, data: bytes) -> tuple[bytes, bytes]:
    digest = hmac.new(key, data, hashlib.sha512).digest()
    return digest[:32], digest[32:]


def _parse_hardened_index(segment: str, path: str) -> int:
    if not segment.endswith("'"):
        raise InvalidKeyError(
            f"Invalid derivation path {path}: SLH-DSA-SHA2-128s supports hardened derivation only"
        )
    digits = segment[:-1]
    if not digits or not digits.isascii() or not digits.isdigit():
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


class SlhDsaSha2128sPrivateKey(PrivateKeyBase):
    """SLH-DSA-SHA2-128s private key (48-byte three-seeds representation)."""

    LENGTH = 48
    # Note: This is not standardized but is described in AIP-137.
    SLIP_0010_SEED = "SLH-DSA-SHA2-128s seed"
    __slots__ = ("_public_key_bytes", "_secret_key", "_three_seeds")

    def __init__(self, three_seeds: bytes) -> None:
        if len(three_seeds) != SlhDsaSha2128sPrivateKey.LENGTH:
            raise InvalidKeyError(
                f"SLH-DSA-SHA2-128s private key must be "
                f"{SlhDsaSha2128sPrivateKey.LENGTH} bytes, got {len(three_seeds)}"
            )
        self._three_seeds = bytes(three_seeds)
        self._secret_key: bytes | None = None
        self._public_key_bytes: bytes | None = None

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SlhDsaSha2128sPrivateKey):
            return NotImplemented
        return hmac.compare_digest(self._three_seeds, other._three_seeds)

    def _variant(self) -> PrivateKeyVariant:
        return PrivateKeyVariant.SLH_DSA_SHA2_128S

    def _derive_keys(self) -> tuple[bytes, bytes]:
        """Return (64-byte FIPS 205 secret key, 32-byte public key), cached."""
        if self._secret_key is None or self._public_key_bytes is None:
            public_key = _derive_public_key_bytes(self._three_seeds)
            self._public_key_bytes = public_key
            self._secret_key = self._three_seeds + public_key[_N:]
        return self._secret_key, self._public_key_bytes

    @classmethod
    def generate(cls) -> SlhDsaSha2128sPrivateKey:
        return cls(secrets.token_bytes(cls.LENGTH))

    @classmethod
    def from_str(cls, value: str, strict: bool | None = None) -> SlhDsaSha2128sPrivateKey:
        raw = parse_hex_input(value, PrivateKeyVariant.SLH_DSA_SHA2_128S, strict)
        return cls(raw)

    @classmethod
    def from_hex(cls, value: str | bytes, strict: bool | None = None) -> SlhDsaSha2128sPrivateKey:
        raw = parse_hex_input(value, PrivateKeyVariant.SLH_DSA_SHA2_128S, strict)
        return cls(raw)

    @classmethod
    def from_derivation_path_inner(cls, path: str, seed: bytes) -> SlhDsaSha2128sPrivateKey:
        """Derive from a hardened SLIP-0010-style path and a raw seed.

        Mirrors the TS SDK: the master key is
        ``HMAC-SHA512("SLH-DSA-SHA2-128s seed", seed)`` and the 48-byte
        private key is the final derived key (32 bytes) followed by the
        first 16 bytes of the final chain code.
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
        # See [AIP-137](https://github.com/aptos-foundation/AIPs/blob/main/aips/aip-137-post-quantum-aptos-accounts-via-slh-dsa-sha2-128s.md#support-for-slip-0010-hd-wallets) for why it is okay to rely partially on the chain code here.  # noqa: E501
        return cls(key + chain_code[:_N])

    @classmethod
    def from_derivation_path(cls, path: str, mnemonic: str) -> SlhDsaSha2128sPrivateKey:
        """Derive from a BIP-39 English mnemonic phrase and a hardened Aptos BIP-44 path."""
        normalized_mnemonic = " ".join(mnemonic.split()).lower()
        if not Bip39MnemonicValidator(Bip39Languages.ENGLISH).IsValid(normalized_mnemonic):
            raise InvalidMnemonicError("Invalid BIP-39 mnemonic phrase")
        _validate_aptos_derivation_path(path)
        seed = Bip39SeedGenerator(normalized_mnemonic, Bip39Languages.ENGLISH).Generate()
        return cls.from_derivation_path_inner(path, seed)

    def hex(self) -> str:
        return f"0x{self._three_seeds.hex()}"

    def public_key(self) -> SlhDsaSha2128sPublicKey:
        _, public_key = self._derive_keys()
        return SlhDsaSha2128sPublicKey(public_key)

    def sign(self, data: bytes) -> SlhDsaSha2128sSignature:
        secret_key, public_key = self._derive_keys()
        backend = _load_pqcrypto()
        signature = bytes(backend.sign(secret_key, data))
        # Self-check: PK.root is derived in pure Python and cached in the
        # 64-byte secret key handed to the backend. A wrong root would make the
        # backend emit signatures that never verify on-chain. Verifying is
        # ~1000x cheaper than signing for SLH-DSA-SHA2-128s (sub-millisecond vs
        # ~250 ms), so check every signature against the derived public key;
        # this also catches backend faults before a bad signature is submitted.
        try:
            backend.verify(public_key, data, signature)
        except Exception as exc:
            raise InvalidKeyError(
                "SLH-DSA-SHA2-128s self-check failed: the produced signature does not "
                "verify against the derived public key"
            ) from exc
        return SlhDsaSha2128sSignature(signature)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> SlhDsaSha2128sPrivateKey:
        return cls(deserializer.to_bytes())

    def serialize(self, serializer: Serializer) -> None:
        serializer.to_bytes(self._three_seeds)


class SlhDsaSha2128sPublicKey(PublicKeyBase):
    """SLH-DSA-SHA2-128s public key (32 bytes)."""

    LENGTH = 32
    __slots__ = ("_raw",)

    def __init__(self, raw: bytes) -> None:
        if len(raw) != SlhDsaSha2128sPublicKey.LENGTH:
            raise InvalidKeyError(
                f"SLH-DSA-SHA2-128s public key must be "
                f"{SlhDsaSha2128sPublicKey.LENGTH} bytes, got {len(raw)}"
            )
        self._raw = bytes(raw)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SlhDsaSha2128sPublicKey):
            return NotImplemented
        return self._raw == other._raw

    def __str__(self) -> str:
        return f"0x{self._raw.hex()}"

    @classmethod
    def from_str(cls, value: str) -> SlhDsaSha2128sPublicKey:
        """Parse strict hex, optionally prefixed with ``slh-dsa-sha2-128s-pub-`` (AIP-80)."""
        return cls(_parse_prefixed_hex(value, PUBLIC_KEY_PREFIX, InvalidKeyError))

    def aip80(self) -> str:
        """The AIP-80 string: ``slh-dsa-sha2-128s-pub-0x<hex>``."""
        return f"{PUBLIC_KEY_PREFIX}{self}"

    def to_crypto_bytes(self) -> bytes:
        return self._raw

    def verify(self, data: bytes, signature: SignatureBase) -> bool:
        if not isinstance(signature, SlhDsaSha2128sSignature):
            return False
        backend = _load_pqcrypto()
        try:
            backend.verify(self._raw, data, signature.data())
        except Exception:
            return False
        return True

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> SlhDsaSha2128sPublicKey:
        return cls(deserializer.to_bytes())

    def serialize(self, serializer: Serializer) -> None:
        serializer.to_bytes(self._raw)


class SlhDsaSha2128sSignature(SignatureBase):
    """SLH-DSA-SHA2-128s signature (7,856 bytes)."""

    LENGTH = 7856
    __slots__ = ("_signature",)

    def __init__(self, signature: bytes) -> None:
        if len(signature) != SlhDsaSha2128sSignature.LENGTH:
            raise InvalidSignatureError(
                f"SLH-DSA-SHA2-128s signature must be "
                f"{SlhDsaSha2128sSignature.LENGTH} bytes, got {len(signature)}"
            )
        self._signature = bytes(signature)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SlhDsaSha2128sSignature):
            return NotImplemented
        return self._signature == other._signature

    def __str__(self) -> str:
        return f"0x{self._signature.hex()}"

    def data(self) -> bytes:
        return self._signature

    @classmethod
    def from_str(cls, value: str) -> SlhDsaSha2128sSignature:
        """Parse strict hex, optionally prefixed with ``slh-dsa-sha2-128s-sig-`` (AIP-80)."""
        return cls(_parse_prefixed_hex(value, SIGNATURE_PREFIX, InvalidSignatureError))

    def aip80(self) -> str:
        """The AIP-80 string: ``slh-dsa-sha2-128s-sig-0x<hex>``."""
        return f"{SIGNATURE_PREFIX}{self}"

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> SlhDsaSha2128sSignature:
        return cls(deserializer.to_bytes())

    def serialize(self, serializer: Serializer) -> None:
        serializer.to_bytes(self._signature)
