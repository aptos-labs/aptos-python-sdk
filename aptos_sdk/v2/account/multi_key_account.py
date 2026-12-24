"""MultiKeyAccount — a K-of-N account whose keys may mix schemes.

Each member key can be Ed25519, Secp256k1, SLH-DSA-SHA2-128s, or ML-DSA-44. The
account address is derived from the :class:`MultiKeyPublicKey` with
authentication scheme ``0x03``; transactions carry an
``AccountAuthenticator::MultiKey``.
"""

from __future__ import annotations

from collections.abc import Sequence

from ..crypto.keys import PrivateKey, PublicKey
from ..crypto.multi_key import (
    MultiKeyPublicKey,
    MultiKeySignature,
    ensure_fits_max_transaction_size,
    preferred_signer_indices,
)
from ..errors import InvalidKeyError, TransactionTooLargeError
from ..transactions.authenticator import AccountAuthenticator, MultiKeyAuthenticator
from ..transactions.raw_transaction import (
    FeePayerRawTransaction,
    MultiAgentRawTransaction,
    RawTransaction,
)
from ..types.account_address import AccountAddress
from .account import Account

type AnyRawTransaction = RawTransaction | MultiAgentRawTransaction | FeePayerRawTransaction


def _ensure_some_signer_set_fits(public_key: MultiKeyPublicKey) -> None:
    """Reject key sets where every threshold-sized signer set is too large.

    The smallest signer set orders keys by ascending signature size (classical
    Ed25519 / Secp256k1 < ML-DSA-44 < SLH-DSA-SHA2-128s), so if even that
    cannot fit in a 64 KiB transaction, the account can never submit one.
    """
    indices = preferred_signer_indices(public_key, range(len(public_key.public_keys)))
    try:
        ensure_fits_max_transaction_size(public_key, indices)
    except TransactionTooLargeError as exc:
        raise InvalidKeyError(
            f"{public_key.signatures_required}-of-{len(public_key.public_keys)} MultiKey account "
            f"can never sign a transaction: {exc}"
        ) from exc


class MultiKeyAccount:
    """A K-of-N MultiKey account holding some (or all) of the member private keys.

    ``signers`` may be any subset of the member keys (``PrivateKey`` or
    :class:`Account`); each is matched to its index in ``multi_key``. Signing
    needs at least ``signatures_required`` of them. By default the signer set
    prefers keys with smaller signatures (classical Ed25519 / Secp256k1 <
    ML-DSA-44 < SLH-DSA-SHA2-128s) and then the lowest index; pass ``indices``
    to :meth:`sign_with` / :meth:`sign_transaction` to choose explicitly.
    """

    __slots__ = ("_address", "_multi_key", "_signers")

    _signers: dict[int, PrivateKey]

    def __init__(
        self,
        multi_key: MultiKeyPublicKey,
        signers: Sequence[PrivateKey | Account],
        *,
        address: AccountAddress | None = None,
    ) -> None:
        if not isinstance(multi_key, MultiKeyPublicKey):
            raise TypeError(f"Expected MultiKeyPublicKey, got {type(multi_key).__name__}")
        _ensure_some_signer_set_fits(multi_key)
        by_index: dict[int, PrivateKey] = {}
        for signer in signers:
            key = signer.private_key if isinstance(signer, Account) else signer
            if not isinstance(key, PrivateKey):
                raise TypeError(f"Expected PrivateKey or Account, got {type(signer).__name__}")
            index = multi_key.get_index(key.public_key())
            if index in by_index:
                raise InvalidKeyError(f"Duplicate signer for MultiKey index {index}")
            by_index[index] = key
        self._multi_key = multi_key
        self._signers = dict(sorted(by_index.items()))
        self._address = address if address is not None else multi_key.account_address()

    @classmethod
    def from_private_keys(
        cls, private_keys: Sequence[PrivateKey], signatures_required: int
    ) -> MultiKeyAccount:
        """Create an account owning every key; key order defines the MultiKey order."""
        multi_key = MultiKeyPublicKey([k.public_key() for k in private_keys], signatures_required)
        return cls(multi_key, private_keys)

    @classmethod
    def from_public_keys_and_signers(
        cls,
        public_keys: Sequence[PublicKey],
        signatures_required: int,
        signers: Sequence[PrivateKey | Account],
        *,
        address: AccountAddress | None = None,
    ) -> MultiKeyAccount:
        """Create from all member public keys plus the private keys you hold."""
        multi_key = MultiKeyPublicKey(public_keys, signatures_required)
        return cls(multi_key, signers, address=address)

    def __repr__(self) -> str:
        return (
            f"MultiKeyAccount({self.signatures_required}-of-{len(self._multi_key)}, "
            f"address={self._address}, signer_indices={self.signer_indices})"
        )

    @property
    def address(self) -> AccountAddress:
        return self._address

    @property
    def public_key(self) -> MultiKeyPublicKey:
        return self._multi_key

    @property
    def signatures_required(self) -> int:
        return self._multi_key.signatures_required

    @property
    def signer_indices(self) -> list[int]:
        """Indices of the member keys this account can sign with, ascending."""
        return list(self._signers)

    def can_sign(self) -> bool:
        return len(self._signers) >= self.signatures_required

    def default_indices(self) -> list[int]:
        """The signer set used when no ``indices`` are given."""
        return preferred_signer_indices(self._multi_key, self._signers)

    def _resolve_indices(self, indices: Sequence[int] | None) -> list[int]:
        if indices is None:
            return self.default_indices()
        chosen = sorted(indices)
        if len(set(chosen)) != len(chosen):
            raise InvalidKeyError(f"Duplicate signer index in {list(indices)}")
        for index in chosen:
            if index not in self._signers:
                raise InvalidKeyError(f"No private key held for MultiKey index {index}")
        if len(chosen) < self.signatures_required:
            raise InvalidKeyError(
                f"Not enough signers: {len(chosen)} < {self.signatures_required} required"
            )
        return chosen

    def sign_with(self, data: bytes, indices: Sequence[int] | None = None) -> MultiKeySignature:
        """Sign ``data`` with the keys at ``indices`` (default: :meth:`default_indices`).

        Raises :class:`~aptos_sdk_v2.errors.TransactionTooLargeError` *before*
        signing if the signature could never fit in a 64 KiB transaction (at
        most 17 ML-DSA-44 or 8 SLH-DSA-SHA2-128s signatures).
        """
        chosen = self._resolve_indices(indices)
        ensure_fits_max_transaction_size(self._multi_key, chosen)
        return MultiKeySignature.from_indexed(
            [(i, self._signers[i].sign(data)) for i in chosen], len(self._multi_key)
        )

    def sign(self, data: bytes) -> MultiKeySignature:
        return self.sign_with(data)

    def verify(self, data: bytes, signature: MultiKeySignature) -> bool:
        return self._multi_key.verify(data, signature)

    def sign_transaction(
        self, txn: AnyRawTransaction, indices: Sequence[int] | None = None
    ) -> AccountAuthenticator:
        """Sign a raw, multi-agent, or fee-payer transaction as this account."""
        signature = self.sign_with(txn.keyed(), indices)
        return AccountAuthenticator(MultiKeyAuthenticator(self._multi_key, signature))

    def sign_simulated(self, indices: Sequence[int] | None = None) -> AccountAuthenticator:
        """A simulation authenticator with zero signatures of the real sizes.

        Defaults to the signer set :meth:`sign_transaction` would use (or, if
        this account holds too few keys, the one
        :meth:`MultiKeyPublicKey.simulation_signature` picks). Explicit
        ``indices`` need not be held by this account.
        """
        if indices is None and self.can_sign():
            indices = self.default_indices()
        signature = self._multi_key.simulation_signature(indices)
        return AccountAuthenticator(MultiKeyAuthenticator(self._multi_key, signature))
