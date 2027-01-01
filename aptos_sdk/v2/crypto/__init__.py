"""Cryptography module."""

from .authentication_key import AuthenticationKey
from .ed25519 import Ed25519PrivateKey, Ed25519PublicKey, Ed25519Signature
from .keys import PrivateKey, PrivateKeyVariant, PublicKey, Signature
from .ml_dsa_44 import MlDsa44PrivateKey, MlDsa44PublicKey, MlDsa44Signature
from .mnemonic import (
    DEFAULT_DERIVATION_PATH,
    DEFAULT_SECP256K1_DERIVATION_PATH,
    derive_ed25519_private_key,
    derive_ml_dsa_44_private_key,
    derive_secp256k1_private_key,
    derive_secp256k1_private_key_legacy,
    derive_slh_dsa_sha2_128s_private_key,
    generate_mnemonic,
    validate_mnemonic,
)
from .multi_key import MultiKey, MultiKeyPublicKey, MultiKeySignature
from .secp256k1 import Secp256k1PrivateKey, Secp256k1PublicKey, Secp256k1Signature
from .single_key import AnyPublicKey, AnyPublicKeyVariant, AnySignature, AnySignatureVariant
from .slh_dsa_sha2_128s import (
    SlhDsaSha2128sPrivateKey,
    SlhDsaSha2128sPublicKey,
    SlhDsaSha2128sSignature,
)

__all__ = [
    "AnyPublicKey",
    "AnyPublicKeyVariant",
    "AnySignature",
    "AnySignatureVariant",
    "AuthenticationKey",
    "DEFAULT_DERIVATION_PATH",
    "DEFAULT_SECP256K1_DERIVATION_PATH",
    "Ed25519PrivateKey",
    "Ed25519PublicKey",
    "Ed25519Signature",
    "MlDsa44PrivateKey",
    "MlDsa44PublicKey",
    "MlDsa44Signature",
    "MultiKey",
    "MultiKeyPublicKey",
    "MultiKeySignature",
    "PrivateKey",
    "PrivateKeyVariant",
    "PublicKey",
    "Secp256k1PrivateKey",
    "Secp256k1PublicKey",
    "Secp256k1Signature",
    "Signature",
    "SlhDsaSha2128sPrivateKey",
    "SlhDsaSha2128sPublicKey",
    "SlhDsaSha2128sSignature",
    "derive_ed25519_private_key",
    "derive_ml_dsa_44_private_key",
    "derive_secp256k1_private_key",
    "derive_secp256k1_private_key_legacy",
    "derive_slh_dsa_sha2_128s_private_key",
    "generate_mnemonic",
    "validate_mnemonic",
]
