"""BIP-39 mnemonic phrase support with BIP-44 key derivation."""

from __future__ import annotations

from bip_utils import (
    Bip39MnemonicGenerator,
    Bip39MnemonicValidator,
    Bip39SeedGenerator,
    Bip39WordsNum,
    Bip44,
    Bip44Changes,
    Bip44Coins,
)

from ..errors import InvalidKeyError, InvalidMnemonicError
from .ed25519 import Ed25519PrivateKey
from .ml_dsa_44 import MlDsa44PrivateKey
from .secp256k1 import Secp256k1PrivateKey
from .slh_dsa_sha2_128s import SlhDsaSha2128sPrivateKey

# Aptos BIP-44 path: m/44'/637'/0'/0'/0'
DEFAULT_DERIVATION_PATH = "m/44'/637'/0'/0'/0'"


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


def derive_ed25519_private_key(
    phrase: str,
    path: str = DEFAULT_DERIVATION_PATH,
) -> Ed25519PrivateKey:
    """Derive an Ed25519 private key from a mnemonic phrase using SLIP-0010 (BIP-44)."""
    if not validate_mnemonic(phrase):
        raise InvalidMnemonicError("Invalid mnemonic phrase")

    seed = Bip39SeedGenerator(phrase).Generate()

    # Parse the BIP-44 derivation path: m/44'/637'/account'/change'/address'
    parts = path.replace("'", "").split("/")
    if len(parts) != 6 or parts[0] != "m" or parts[1] != "44" or parts[2] != "637":
        raise InvalidMnemonicError(
            f"Invalid derivation path: {path}. "
            "Expected BIP-44 format: m/44'/637'/account'/change'/address'"
        )
    try:
        account_idx = int(parts[3])
        change_idx = int(parts[4])
        address_idx = int(parts[5])
    except ValueError as exc:
        raise InvalidMnemonicError(
            f"Invalid derivation path: {path}. Non-numeric segment: {exc}"
        ) from exc
    if change_idx != 0:
        raise InvalidMnemonicError(
            f"Invalid derivation path: {path}. Aptos uses change index 0 (external chain) only."
        )

    bip44_ctx = (
        Bip44.FromSeed(seed, Bip44Coins.APTOS)
        .Purpose()
        .Coin()
        .Account(account_idx)
        .Change(Bip44Changes.CHAIN_EXT)
        .AddressIndex(address_idx)
    )

    raw_key = bip44_ctx.PrivateKey().Raw().ToBytes()
    return Ed25519PrivateKey.from_hex(raw_key)


def derive_secp256k1_private_key(
    phrase: str,
    path: str = DEFAULT_DERIVATION_PATH,
) -> Secp256k1PrivateKey:
    """Derive a Secp256k1 private key from a mnemonic phrase using BIP-32/BIP-44."""
    if not validate_mnemonic(phrase):
        raise InvalidMnemonicError("Invalid mnemonic phrase")

    seed = Bip39SeedGenerator(phrase).Generate()

    # Parse the BIP-44 derivation path: m/44'/637'/account'/change'/address'
    parts = path.replace("'", "").split("/")
    if len(parts) != 6 or parts[0] != "m" or parts[1] != "44" or parts[2] != "637":
        raise InvalidMnemonicError(
            f"Invalid derivation path: {path}. "
            "Expected BIP-44 format: m/44'/637'/account'/change'/address'"
        )
    try:
        account_idx = int(parts[3])
        change_idx = int(parts[4])
        address_idx = int(parts[5])
    except ValueError as exc:
        raise InvalidMnemonicError(
            f"Invalid derivation path: {path}. Non-numeric segment: {exc}"
        ) from exc
    if change_idx != 0:
        raise InvalidMnemonicError(
            f"Invalid derivation path: {path}. Aptos uses change index 0 (external chain) only."
        )

    bip44_ctx = (
        Bip44.FromSeed(seed, Bip44Coins.APTOS)
        .Purpose()
        .Coin()
        .Account(account_idx)
        .Change(Bip44Changes.CHAIN_EXT)
        .AddressIndex(address_idx)
    )

    raw_key = bip44_ctx.PrivateKey().Raw().ToBytes()
    return Secp256k1PrivateKey.from_hex(raw_key)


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
