"""Unit tests for BIP-39 mnemonic generation and key derivation."""

import pytest
from bip_utils import Bip32Slip10Ed25519, Bip39SeedGenerator

from aptos_sdk_v2.account import Account
from aptos_sdk_v2.crypto.mnemonic import (
    derive_ed25519_private_key,
    derive_secp256k1_private_key,
    derive_secp256k1_private_key_legacy,
    generate_mnemonic,
    validate_mnemonic,
)
from aptos_sdk_v2.errors import InvalidMnemonicError

VECTOR_PHRASE = "shoot island position soft burden budget tooth cruel issue economy destroy above"
SECP256K1_VECTOR = (
    "secp256k1-priv-0x1eec55afc2f72c4ab7b46c84d761739035ac420a2b6b22cef3411adaf91ce1f7"
)
LEGACY_KEY = "0x5d996aa76b3212142792d9130796cd2e11e3c445a93118c08414df4f66bc60ec"


class TestMnemonicGeneration:
    def test_generate_12_words(self):
        phrase = generate_mnemonic(12)
        words = phrase.split()
        assert len(words) == 12
        assert validate_mnemonic(phrase)

    def test_generate_24_words(self):
        phrase = generate_mnemonic(24)
        words = phrase.split()
        assert len(words) == 24
        assert validate_mnemonic(phrase)

    def test_invalid_word_count(self):
        with pytest.raises(ValueError):
            generate_mnemonic(15)


class TestMnemonicValidation:
    def test_valid_phrase(self):
        phrase = generate_mnemonic()
        assert validate_mnemonic(phrase)

    def test_invalid_phrase(self):
        assert not validate_mnemonic("invalid mnemonic phrase that is not real")


class TestKeyDerivation:
    def test_derive_ed25519_deterministic(self):
        phrase = generate_mnemonic()
        key1 = derive_ed25519_private_key(phrase)
        key2 = derive_ed25519_private_key(phrase)
        assert key1 == key2

    def test_different_phrase_different_key(self):
        phrase1 = generate_mnemonic()
        phrase2 = generate_mnemonic()
        key1 = derive_ed25519_private_key(phrase1)
        key2 = derive_ed25519_private_key(phrase2)
        assert key1 != key2

    def test_invalid_phrase_raises(self):
        with pytest.raises(InvalidMnemonicError):
            derive_ed25519_private_key("not a valid mnemonic phrase")

    def test_derive_secp256k1(self):
        from aptos_sdk_v2.crypto.mnemonic import derive_secp256k1_private_key
        from aptos_sdk_v2.crypto.secp256k1 import Secp256k1PrivateKey

        phrase = generate_mnemonic()
        key = derive_secp256k1_private_key(phrase)
        assert isinstance(key, Secp256k1PrivateKey)

    def test_derive_secp256k1_deterministic(self):
        from aptos_sdk_v2.crypto.mnemonic import derive_secp256k1_private_key

        phrase = generate_mnemonic()
        k1 = derive_secp256k1_private_key(phrase)
        k2 = derive_secp256k1_private_key(phrase)
        assert k1 == k2

    def test_derive_secp256k1_invalid_phrase(self):
        from aptos_sdk_v2.crypto.mnemonic import derive_secp256k1_private_key

        with pytest.raises(InvalidMnemonicError):
            derive_secp256k1_private_key("invalid phrase here")

    def test_derive_ed25519_bad_path(self):
        phrase = generate_mnemonic()
        with pytest.raises(InvalidMnemonicError, match="Invalid derivation"):
            derive_ed25519_private_key(phrase, "bad/path")

    def test_derive_secp256k1_bad_path(self):
        from aptos_sdk_v2.crypto.mnemonic import derive_secp256k1_private_key

        phrase = generate_mnemonic()
        with pytest.raises(InvalidMnemonicError, match="Invalid derivation"):
            derive_secp256k1_private_key(phrase, "bad/path")

    def test_non_numeric_path_segment_raises_invalid_mnemonic(self):
        """Non-numeric path segments must raise InvalidMnemonicError, not ValueError."""
        from aptos_sdk_v2.crypto.mnemonic import derive_secp256k1_private_key

        phrase = generate_mnemonic()
        bad_path = "m/44'/637'/x'/0'/0'"
        with pytest.raises(InvalidMnemonicError, match="Non-numeric segment"):
            derive_ed25519_private_key(phrase, bad_path)
        with pytest.raises(InvalidMnemonicError, match="Non-numeric segment"):
            derive_secp256k1_private_key(phrase, bad_path)

    def test_extra_path_segments_rejected(self):
        """Paths with more or fewer than 6 segments must be rejected."""
        phrase = generate_mnemonic()
        with pytest.raises(InvalidMnemonicError):
            derive_ed25519_private_key(phrase, "m/44'/637'/0'/0'/0'/extra")

    def test_nonzero_change_index_is_honoured(self):
        key = derive_ed25519_private_key(VECTOR_PHRASE, "m/44'/637'/0'/1'/0'")
        assert key != derive_ed25519_private_key(VECTOR_PHRASE, "m/44'/637'/0'/0'/0'")
        node = Bip32Slip10Ed25519.FromSeed(Bip39SeedGenerator(VECTOR_PHRASE).Generate())
        expected = node.DerivePath("m/44'/637'/0'/1'/0'").PrivateKey().Raw().ToHex()
        assert key.hex() == f"0x{expected}"


class TestDerivationVectors:
    """Values shared with the TypeScript and Rust SDKs."""

    def test_secp256k1_matches_ts_sdk_vector(self):
        key = derive_secp256k1_private_key(VECTOR_PHRASE, "m/44'/637'/0'/0/0")
        assert key.aip80() == SECP256K1_VECTOR
        # It is also the default path.
        assert derive_secp256k1_private_key(VECTOR_PHRASE) == key
        account = Account.from_mnemonic(VECTOR_PHRASE, secp256k1=True)
        assert account.private_key == key
        assert str(account.address) == (
            "0x4b4aa8759fcef40ba49e999409eb73a98252f44f6612a4de2b23bad5c37b15a6"
        )

    def test_secp256k1_honours_hardening_markers(self):
        plain = derive_secp256k1_private_key(VECTOR_PHRASE, "m/44'/637'/0'/0/0")
        hardened = derive_secp256k1_private_key(VECTOR_PHRASE, "m/44'/637'/0'/0'/0'")
        assert plain != hardened

    def test_secp256k1_key_is_not_the_ed25519_key(self):
        for path in ("m/44'/637'/0'/0/0", "m/44'/637'/0'/0'/0'"):
            secp = derive_secp256k1_private_key(VECTOR_PHRASE, path)
            assert secp.hex() != derive_ed25519_private_key(VECTOR_PHRASE).hex()

    def test_ed25519_default_is_unchanged(self):
        key = derive_ed25519_private_key(VECTOR_PHRASE)
        assert key.hex() == LEGACY_KEY

    def test_legacy_helper_reproduces_old_secp256k1_key(self):
        for path in ("m/44'/637'/0'/0'/0'", "m/44'/637'/0'/0/0"):
            with pytest.warns(DeprecationWarning):
                key = derive_secp256k1_private_key_legacy(VECTOR_PHRASE, path)
            assert key.hex() == LEGACY_KEY

    @pytest.mark.parametrize(
        "path",
        [
            "m/44/637/0/0/0",
            "m/44'/637'/0/0'/0'",
            "m/44'/637'/2147483648'/0'/0'",
            "m/44'/637'/0'/0'/2147483648'",
            "m/44'/637'/0'/0'/00'",
            "m/44'/637'/0'/0'/0''",
            "m/44'/637'/-1'/0'/0'",
            "m/44'/637'/0'/0'/ 0'",
        ],
    )
    def test_malformed_paths_rejected(self, path):
        with pytest.raises(InvalidMnemonicError, match="Invalid derivation path"):
            derive_ed25519_private_key(VECTOR_PHRASE, path)
        with pytest.raises(InvalidMnemonicError, match="Invalid derivation path"):
            derive_secp256k1_private_key(VECTOR_PHRASE, path)

    @pytest.mark.parametrize("path", ["m/44'/637'/0'/0/0", "m/44'/637'/0'/0'/0"])
    def test_ed25519_requires_hardened_segments(self, path):
        with pytest.raises(InvalidMnemonicError, match="must be hardened"):
            derive_ed25519_private_key(VECTOR_PHRASE, path)
