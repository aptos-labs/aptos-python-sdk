"""AuthenticationKey — derives account addresses from public keys."""

from __future__ import annotations

import hashlib

from ..types.account_address import AccountAddress, AuthKeyScheme
from .ed25519 import Ed25519PublicKey
from .keys import PublicKey
from .ml_dsa_44 import MlDsa44PublicKey
from .multi_key import MultiKeyPublicKey
from .secp256k1 import Secp256k1PublicKey
from .single_key import AnyPublicKey
from .slh_dsa_sha2_128s import SlhDsaSha2128sPublicKey


class AuthenticationKey:
    """Derives an account address from a public key using the appropriate scheme."""

    __slots__ = ("_data",)

    def __init__(self, data: bytes) -> None:
        self._data = data

    @classmethod
    def from_public_key(cls, key: PublicKey) -> AuthenticationKey:
        # Auto-wrap non-Ed25519 keys into AnyPublicKey for single-key auth
        if isinstance(key, Secp256k1PublicKey | SlhDsaSha2128sPublicKey | MlDsa44PublicKey):
            key = AnyPublicKey(key)

        hasher = hashlib.sha3_256()
        hasher.update(key.to_crypto_bytes())

        if isinstance(key, Ed25519PublicKey):
            hasher.update(AuthKeyScheme.ED25519)
        elif isinstance(key, AnyPublicKey):
            hasher.update(AuthKeyScheme.SINGLE_KEY)
        elif isinstance(key, MultiKeyPublicKey):
            hasher.update(AuthKeyScheme.MULTI_KEY)
        else:
            raise ValueError(f"Unsupported public key type: {type(key).__name__}")

        return cls(hasher.digest())

    @property
    def data(self) -> bytes:
        """The raw 32-byte authentication key."""
        return self._data

    def account_address(self) -> AccountAddress:
        return AccountAddress(self._data)

    def hex(self) -> str:
        return f"0x{self._data.hex()}"
