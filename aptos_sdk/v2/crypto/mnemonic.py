"""BIP-39 mnemonic phrase support with BIP-44 key derivation."""

from __future__ import annotations

import warnings

from bip_utils import (
    Bip32Slip10Ed25519,
    Bip32Slip10Secp256k1,
    Bip39MnemonicGenerator,
    Bip39MnemonicValidator,
    Bip39SeedGenerator,
    Bip39WordsNum,
)

from ..errors import InvalidKeyError, InvalidMnemonicError
from .ed25519 import Ed25519PrivateKey
from .ml_dsa_44 import MlDsa44PrivateKey
from .secp256k1 import Secp256k1PrivateKey
from .slh_dsa_sha2_128s import SlhDsaSha2128sPrivateKey

# Aptos BIP-44 path: m/44'/637'/0'/0'/0'
DEFAULT_DERIVATION_PATH = "m/44'/637'/0'/0'/0'"
# Secp256k1 uses BIP-32, where the change and address segments are not hardened by convention.
DEFAULT_SECP256K1_DERIVATION_PATH = "m/44'/637'/0'/0/0"

_HARDENED_OFFSET = 0x80000000


def generate_mnemonic(word_count: int = 12) -> str:
    """Generate a new BIP-39 mnemonic phrase."""
    match word_count:
        case 12:
            words_num = Bip39WordsNum.WORDS_NUM_12
        case 24:
            words_num = Bip39WordsNum.WORDS_NUM_24
        case _:
            raise ValueError("Word count must be 12 or 24")
    return str(Bip39MnemonicGenerator().FromWordsNumber(words_num))


def validate_mnemonic(phrase: str) -> bool:
    """Check if a mnemonic phrase is valid."""
    return Bip39MnemonicValidator().IsValid(phrase)


def _parse_bip44_path(path: str, *, allow_non_hardened: bool) -> str:
    """Validate an Aptos BIP-44 path and return it unchanged.

    The purpose, coin, and account segments must be hardened. The change and address segments
    must be too unless ``allow_non_hardened`` is set. Hardening markers are never added or
    dropped: a path that cannot be derived exactly as written is rejected.
    """
    parts = path.split("/")
    if len(parts) != 6 or parts[:3] != ["m", "44'", "637'"]:
        raise InvalidMnemonicError(
            f"Invalid derivation path: {path}. "
            "Expected BIP-44 format: m/44'/637'/account'/change'/address'"
        )
    for position, segment in enumerate(parts[3:]):
        digits = segment.removesuffix("'")
        if not digits.isascii() or not digits.isdigit():
            raise InvalidMnemonicError(
                f"Invalid derivation path: {path}. Non-numeric segment: {segment!r}"
            )
        if len(digits) > 1 and digits[0] == "0":
            raise InvalidMnemonicError(
                f"Invalid derivation path: {path}. Segment {segment!r} has leading zeroes"
            )
        if len(digits) > 10 or int(digits) >= _HARDENED_OFFSET:
            raise InvalidMnemonicError(
                f"Invalid derivation path: {path}. Index {digits} must be below 2^31"
            )
        if digits == segment and (position == 0 or not allow_non_hardened):
            raise InvalidMnemonicError(
                f"Invalid derivation path: {path}. Segment {segment!r} must be hardened"
            )
    return path


def _mnemonic_to_seed(phrase: str) -> bytes:
    if not validate_mnemonic(phrase):
        raise InvalidMnemonicError("Invalid mnemonic phrase")
    return Bip39SeedGenerator(phrase).Generate()


def derive_ed25519_private_key(
    phrase: str,
    path: str = DEFAULT_DERIVATION_PATH,
) -> Ed25519PrivateKey:
    """Derive an Ed25519 private key from a mnemonic phrase using SLIP-0010.

    Every path segment must be hardened (``m/44'/637'/account'/change'/address'``), since
    SLIP-0010 defines no other derivation for Ed25519.
    """
    seed = _mnemonic_to_seed(phrase)
    _parse_bip44_path(path, allow_non_hardened=False)
    node = Bip32Slip10Ed25519.FromSeed(seed).DerivePath(path)
    return Ed25519PrivateKey.from_hex(node.PrivateKey().Raw().ToBytes())


def derive_secp256k1_private_key(
    phrase: str,
    path: str = DEFAULT_SECP256K1_DERIVATION_PATH,
) -> Secp256k1PrivateKey:
    """Derive a Secp256k1 private key from a mnemonic phrase using BIP-32.

    The path is ``m/44'/637'/account'/change/address``. The last two segments may be hardened
    or not and are derived exactly as written, so ``0/0`` and ``0'/0'`` are different keys.

    Releases up to 0.13.2 (standalone v2: 0.2.2) derived a different key here; see
    :func:`derive_secp256k1_private_key_legacy` to recover accounts created with them.
    """
    seed = _mnemonic_to_seed(phrase)
    _parse_bip44_path(path, allow_non_hardened=True)
    node = Bip32Slip10Secp256k1.FromSeed(seed).DerivePath(path)
    return Secp256k1PrivateKey.from_hex(node.PrivateKey().Raw().ToBytes())


def derive_secp256k1_private_key_legacy(
    phrase: str,
    path: str = DEFAULT_DERIVATION_PATH,
) -> Secp256k1PrivateKey:
    """Reproduce the incorrect Secp256k1 derivation of releases up to 0.13.2 (v2: 0.2.2).

    .. deprecated::
        Only for moving funds out of accounts created by those releases. They used the SLIP-0010
        *Ed25519* tree, so the secret equals the Ed25519 key of the same phrase and no other
        wallet derives it, and they ignored hardening markers in ``path``.
    """
    warnings.warn(
        "derive_secp256k1_private_key_legacy reproduces an incorrect derivation; use it only "
        "to recover funds, then move them to a derive_secp256k1_private_key account",
        DeprecationWarning,
        stacklevel=2,
    )
    parts = path.replace("'", "").split("/")
    if len(parts) != 6 or parts[:3] != ["m", "44", "637"] or parts[4] != "0":
        raise InvalidMnemonicError(
            f"Invalid derivation path: {path}. Expected m/44'/637'/account'/0'/address'"
        )
    hardened = f"m/44'/637'/{parts[3]}'/0'/{parts[5]}'"
    key = derive_ed25519_private_key(phrase, hardened)
    return Secp256k1PrivateKey.from_hex(key.hex(), strict=False)


def derive_slh_dsa_sha2_128s_private_key(
    phrase: str,
    path: str = DEFAULT_DERIVATION_PATH,
) -> SlhDsaSha2128sPrivateKey:
    """Derive an SLH-DSA-SHA2-128s private key from a BIP-39 English mnemonic phrase.

    Uses the SLIP-0010-style derivation described in AIP-137
    (``"SLH-DSA-SHA2-128s seed"`` as the HMAC key): requires hardened BIP-44
    format ``m/44'/637'/a'/c'/i'`` and validates against the BIP-39 English
    wordlist and checksum.
    """
    try:
        return SlhDsaSha2128sPrivateKey.from_derivation_path(path, phrase)
    except InvalidKeyError as exc:
        raise InvalidMnemonicError(str(exc)) from exc


def derive_ml_dsa_44_private_key(
    phrase: str,
    path: str = DEFAULT_DERIVATION_PATH,
) -> MlDsa44PrivateKey:
    """Derive an ML-DSA-44 private key from a BIP-39 English mnemonic phrase.

    Uses SLIP-0010-style hardened derivation with ``"ML-DSA-44 seed"`` as the
    root HMAC key: requires hardened BIP-44 format ``m/44'/637'/a'/c'/i'`` and
    validates against the BIP-39 English wordlist and checksum.
    """
    try:
        return MlDsa44PrivateKey.from_derivation_path(path, phrase)
    except InvalidKeyError as exc:
        raise InvalidMnemonicError(str(exc)) from exc
