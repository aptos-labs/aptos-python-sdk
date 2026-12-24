# Copyright © Aptos Foundation
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import json
import tempfile
import unittest
from typing import Iterable, List, Optional, Sequence, Tuple

from . import (
    asymmetric_crypto,
    asymmetric_crypto_wrapper,
    ed25519,
    ml_dsa_44,
    secp256k1_ecdsa,
    slh_dsa_sha2_128s,
)
from .account_address import AccountAddress
from .authenticator import AccountAuthenticator, MultiKeyAuthenticator
from .bcs import Serializer
from .errors import InvalidKeyError, TransactionTooLargeError
from .transactions import RawTransactionInternal


def _address_key(public_key: asymmetric_crypto.PublicKey) -> asymmetric_crypto.PublicKey:
    """
    The key an account address is derived from: Ed25519 keys use the legacy Ed25519 scheme,
    every other single key is wrapped as ``AnyPublicKey`` (SingleKey scheme).
    """
    if isinstance(public_key, (ed25519.PublicKey, asymmetric_crypto_wrapper.PublicKey)):
        return public_key
    return asymmetric_crypto_wrapper.PublicKey(public_key)


def _private_key_from_str(key: str) -> asymmetric_crypto.PrivateKey:
    """
    Parse a private key string, choosing the scheme from its AIP-80 prefix (Ed25519 when
    there is no recognized prefix, for backwards compatibility).
    """
    prefixes = asymmetric_crypto.PrivateKey.AIP80_PREFIXES
    if key.startswith(prefixes[asymmetric_crypto.PrivateKeyVariant.Secp256k1]):
        return secp256k1_ecdsa.PrivateKey.from_str(key)
    if key.startswith(prefixes[asymmetric_crypto.PrivateKeyVariant.SlhDsaSha2128s]):
        return slh_dsa_sha2_128s.PrivateKey.from_str(key)
    if key.startswith(prefixes[asymmetric_crypto.PrivateKeyVariant.MlDsa44]):
        return ml_dsa_44.PrivateKey.from_str(key)
    return ed25519.PrivateKey.from_str(key)


class Account:
    """Represents an account as well as the private, public key-pair for the Aptos blockchain."""

    account_address: AccountAddress
    private_key: asymmetric_crypto.PrivateKey

    def __init__(self, account_address: AccountAddress, private_key: asymmetric_crypto.PrivateKey):
        self.account_address = account_address
        self.private_key = private_key

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Account):
            return NotImplemented
        return (
            self.account_address == other.account_address and self.private_key == other.private_key
        )

    @classmethod
    def generate(cls) -> Account:
        """Generate a new Ed25519 account with a random private key.

        :returns: A new Account with a freshly generated Ed25519 key pair.
        """
        private_key = ed25519.PrivateKey.random()
        account_address = AccountAddress.from_key(private_key.public_key())
        return cls(account_address, private_key)

    @classmethod
    def generate_secp256k1_ecdsa(cls) -> Account:
        """Generate a new Secp256k1 ECDSA account with a random private key.

        :returns: A new Account with a freshly generated Secp256k1 key pair.
        """
        private_key = secp256k1_ecdsa.PrivateKey.random()
        public_key = asymmetric_crypto_wrapper.PublicKey(private_key.public_key())
        account_address = AccountAddress.from_key(public_key)
        return cls(account_address, private_key)

    @classmethod
    def generate_slh_dsa_sha2_128s(cls) -> Account:
        """Generate a new SLH-DSA-SHA2-128s (post-quantum) SingleKey account.

        :returns: A new Account with a freshly generated SLH-DSA-SHA2-128s key pair.
        """
        return cls.from_private_key(slh_dsa_sha2_128s.PrivateKey.random())

    @classmethod
    def generate_ml_dsa_44(cls) -> Account:
        """Generate a new ML-DSA-44 (post-quantum) SingleKey account.

        :returns: A new Account with a freshly generated ML-DSA-44 key pair.
        """
        return cls.from_private_key(ml_dsa_44.PrivateKey.random())

    @classmethod
    def from_ml_dsa_44_mnemonic(cls, phrase: str, path: str = "m/44'/637'/0'/0'/0'") -> Account:
        """Derive an ML-DSA-44 SingleKey account from a BIP-39 English mnemonic phrase.

        :param phrase: The BIP-39 English mnemonic phrase.
        :param path: Hardened Aptos BIP-44 derivation path (default ``m/44'/637'/0'/0'/0'``).
        :returns: An Account derived from the mnemonic and path.
        """
        return cls.from_private_key(ml_dsa_44.PrivateKey.from_derivation_path(path, phrase))

    @classmethod
    def from_private_key(cls, private_key: asymmetric_crypto.PrivateKey) -> Account:
        """Create an Account from a private key, deriving its address.

        Ed25519 keys use the legacy Ed25519 authentication key scheme; secp256k1,
        SLH-DSA-SHA2-128s, and ML-DSA-44 keys use the SingleKey scheme.

        :param private_key: The account's private key.
        :returns: An Account at the address derived from the key.
        """
        account_address = AccountAddress.from_key(_address_key(private_key.public_key()))
        return cls(account_address, private_key)

    @classmethod
    def load_key(cls, key: str) -> Account:
        """Create an Account from a private key string.

        The scheme is chosen from the AIP-80 prefix (``secp256k1-priv-``,
        ``slh-dsa-sha2-128s-priv-``, or ``ml-dsa-44-priv-``); any other string is parsed
        as an Ed25519 key.

        :param key: Hex-encoded or AIP-80 private key string.
        :returns: An Account derived from the given private key.
        """
        return cls.from_private_key(_private_key_from_str(key))

    @classmethod
    def load(cls, path: str) -> Account:
        """Load an Account from a JSON file containing ``account_address`` and ``private_key``.

        :param path: Path to the JSON file.
        :returns: The deserialized Account.
        """
        with open(path) as file:
            data = json.load(file)
        return cls(
            AccountAddress.from_str_relaxed(data["account_address"]),
            _private_key_from_str(data["private_key"]),
        )

    def store(self, path: str) -> None:
        """Store the Account as a JSON file.

        :param path: Path to write the JSON file.
        """
        aip80 = getattr(self.private_key, "aip80", None)
        data = {
            "account_address": str(self.account_address),
            # ``aip80()`` is explicit: some keys redact ``str()``.
            "private_key": aip80() if aip80 is not None else str(self.private_key),
        }
        with open(path, "w") as file:
            json.dump(data, file)

    def address(self) -> AccountAddress:
        """Returns the address associated with the given account"""

        return self.account_address

    def auth_key(self) -> str:
        """Returns the auth_key for the associated account"""
        return str(AccountAddress.from_key(_address_key(self.private_key.public_key())))

    def sign(self, data: bytes) -> asymmetric_crypto.Signature:
        """Sign arbitrary data with this account's private key.

        :param data: The bytes to sign.
        :returns: The cryptographic signature.
        """
        return self.private_key.sign(data)

    def sign_simulated_transaction(
        self, transaction: RawTransactionInternal
    ) -> AccountAuthenticator:
        """Create a simulated transaction authenticator (zero-filled signature).

        :param transaction: The raw transaction to create a simulated signature for.
        :returns: An AccountAuthenticator suitable for transaction simulation.
        """
        return transaction.sign_simulated(self.private_key.public_key())

    def sign_transaction(self, transaction: RawTransactionInternal) -> AccountAuthenticator:
        """Sign a transaction with this account's private key.

        :param transaction: The raw transaction to sign.
        :returns: An AccountAuthenticator containing the real signature.
        """
        return transaction.sign(self.private_key)

    def public_key(self) -> asymmetric_crypto.PublicKey:
        """Returns the public key for the associated account"""

        return self.private_key.public_key()


def _simulation_signature(
    public_key: asymmetric_crypto_wrapper.PublicKey,
) -> asymmetric_crypto.Signature:
    """An all-zero signature of the right scheme and size for ``public_key``."""
    if public_key.variant == asymmetric_crypto_wrapper.PublicKey.ED25519:
        return ed25519.Signature(b"\x00" * ed25519.Signature.LENGTH)
    if public_key.variant == asymmetric_crypto_wrapper.PublicKey.SECP256K1_ECDSA:
        return secp256k1_ecdsa.Signature(b"\x00" * secp256k1_ecdsa.Signature.LENGTH)
    if public_key.variant == asymmetric_crypto_wrapper.PublicKey.ML_DSA_44:
        return ml_dsa_44.Signature(b"\x00" * ml_dsa_44.Signature.LENGTH)
    if public_key.variant == asymmetric_crypto_wrapper.PublicKey.SLH_DSA_SHA2_128S:
        return slh_dsa_sha2_128s.Signature(b"\x00" * slh_dsa_sha2_128s.Signature.LENGTH)
    raise InvalidKeyError(f"Unsupported public key variant for simulation: {public_key.variant}")


def _signer_size_rank(variant: int) -> int:
    """Order signer variants from smallest signature size to largest."""
    if variant == asymmetric_crypto_wrapper.PublicKey.SLH_DSA_SHA2_128S:
        return 2
    if variant == asymmetric_crypto_wrapper.PublicKey.ML_DSA_44:
        return 1
    return 0


#: aptos-core ``max_transaction_size_in_bytes`` (64 KiB, BCS ``SignedTransaction``).
MAX_TRANSACTION_SIZE_IN_BYTES = 64 * 1024

# Lower bound on the BCS size of any RawTransaction, ignoring the payload body:
# sender (32) + sequence number (8) + payload variant (1) + max gas (8) +
# gas unit price (8) + expiration (8) + chain id (1).
_MIN_RAW_TRANSACTION_LEN = 32 + 8 + 1 + 8 + 8 + 8 + 1
# TransactionAuthenticator variant + AccountAuthenticator::MultiKey variant.
_AUTHENTICATOR_TAGS_LEN = 2


def _preferred_signer_indices(
    multi_public_key: asymmetric_crypto_wrapper.MultiPublicKey, available: Iterable[int]
) -> List[int]:
    """
    Pick ``threshold`` of the ``available`` key indices, ascending: keys with smaller
    signatures first (Ed25519 / secp256k1, then ML-DSA-44, then SLH-DSA-SHA2-128s), then
    the lowest index. This is also the smallest signer set, so if it does not fit in a
    transaction, no set drawn from ``available`` does.
    """
    keys = multi_public_key.keys
    candidates = sorted(
        set(available),
        key=lambda i: (
            _signer_size_rank(keys[i].variant),
            i,
        ),
    )
    if len(candidates) < multi_public_key.threshold:
        raise ValueError(
            f"Not enough signers: {len(candidates)} available, "
            f"{multi_public_key.threshold} required"
        )
    return sorted(candidates[: multi_public_key.threshold])


def _signed_transaction_size_lower_bound(
    multi_public_key: asymmetric_crypto_wrapper.MultiPublicKey, indices: Sequence[int]
) -> int:
    """
    Smallest possible ``SignedTransaction`` size when signing with the keys at ``indices``:
    the fixed RawTransaction fields (no payload body), the authenticator tags,
    ``BCS(MultiKey)`` and the exact BCS size of the MultiKey signature.
    """
    keys = multi_public_key.keys
    signature = asymmetric_crypto_wrapper.MultiSignature(
        [(index, _simulation_signature(keys[index])) for index in indices],
        num_keys=len(keys),
    )
    ser = Serializer()
    signature.serialize(ser)
    return (
        _MIN_RAW_TRANSACTION_LEN
        + _AUTHENTICATOR_TAGS_LEN
        + len(multi_public_key.to_crypto_bytes())
        + len(ser.output())
    )


def _ensure_fits_max_transaction_size(
    multi_public_key: asymmetric_crypto_wrapper.MultiPublicKey, indices: Sequence[int]
) -> None:
    """
    Raise :class:`~aptos_sdk.errors.TransactionTooLargeError` if a transaction signed by
    ``indices`` can never fit in 64 KiB. Call before signing: large post-quantum
    signatures (2,420 B for ML-DSA-44, 7,856 B for SLH-DSA-SHA2-128s) can exceed the cap.
    """
    lower_bound = _signed_transaction_size_lower_bound(multi_public_key, indices)
    if lower_bound > MAX_TRANSACTION_SIZE_IN_BYTES:
        num_mldsa = sum(
            1
            for i in indices
            if multi_public_key.keys[i].variant == asymmetric_crypto_wrapper.PublicKey.ML_DSA_44
        )
        num_slh = sum(
            1
            for i in indices
            if multi_public_key.keys[i].variant
            == asymmetric_crypto_wrapper.PublicKey.SLH_DSA_SHA2_128S
        )
        parts: List[str] = []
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


def _ensure_some_signer_set_fits(
    multi_public_key: asymmetric_crypto_wrapper.MultiPublicKey,
) -> None:
    """Reject MultiKeys where every ``threshold``-sized signer set is too large to submit."""
    indices = _preferred_signer_indices(multi_public_key, range(len(multi_public_key.keys)))
    try:
        _ensure_fits_max_transaction_size(multi_public_key, indices)
    except TransactionTooLargeError as exc:
        raise InvalidKeyError(
            f"{multi_public_key.threshold}-of-{len(multi_public_key.keys)} MultiKey account "
            f"can never sign a transaction: {exc}"
        ) from exc


class MultiKeyAccount:
    """
    An account controlled by a K-of-N MultiKey (authentication key scheme 3).

    Members may mix Ed25519, secp256k1, SLH-DSA-SHA2-128s, and ML-DSA-44 keys. The account
    holds the private keys of some (at least ``threshold``) of the members and signs with
    ``threshold`` of them, preferring keys with smaller signatures (Ed25519 / secp256k1,
    then ML-DSA-44, then SLH-DSA-SHA2-128s) and then the lowest index.

    A signed transaction may be at most 64 KiB, which holds at most 17 ML-DSA-44 or 8
    SLH-DSA-SHA2-128s signatures. MultiKeys where no ``threshold``-sized signer set could
    ever fit are rejected with :class:`~aptos_sdk.errors.InvalidKeyError`, and signing
    raises :class:`~aptos_sdk.errors.TransactionTooLargeError` *before* producing any
    signature if the held keys only allow a signer set that is too large.
    """

    multi_public_key: asymmetric_crypto_wrapper.MultiPublicKey
    signers: List[Tuple[int, asymmetric_crypto.PrivateKey]]
    account_address: AccountAddress

    def __init__(
        self,
        multi_public_key: asymmetric_crypto_wrapper.MultiPublicKey,
        private_keys: List[asymmetric_crypto.PrivateKey],
        account_address: Optional[AccountAddress] = None,
    ):
        """
        :param multi_public_key: The account's MultiKey.
        :param private_keys: Private keys of members of ``multi_public_key``.
        :param account_address: The account address; defaults to the address derived from
            ``multi_public_key`` (differs only after a key rotation).
        :raises InvalidKeyError: If no signer set of ``multi_public_key`` could ever fit in
            a 64 KiB transaction.
        """
        _ensure_some_signer_set_fits(multi_public_key)
        signers: List[Tuple[int, asymmetric_crypto.PrivateKey]] = []
        for private_key in private_keys:
            index = multi_public_key.get_index(private_key.public_key())
            if any(index == existing for existing, _ in signers):
                raise ValueError(f"Duplicate private key for MultiKey index {index}")
            signers.append((index, private_key))
        if len(signers) < multi_public_key.threshold:
            raise ValueError(
                f"Not enough signers: {len(signers)} private key(s) provided, "
                f"{multi_public_key.threshold} required"
            )
        signers.sort(key=lambda x: x[0])
        self.multi_public_key = multi_public_key
        self.signers = signers
        self.account_address = (
            account_address
            if account_address is not None
            else AccountAddress.from_key(multi_public_key)
        )

    @classmethod
    def from_private_keys(
        cls, private_keys: List[asymmetric_crypto.PrivateKey], threshold: int
    ) -> MultiKeyAccount:
        """Create a ``threshold``-of-N MultiKey account whose members are ``private_keys``.

        :param private_keys: All member private keys, in MultiKey index order.
        :param threshold: Number of signatures required.
        :returns: The MultiKey account.
        """
        multi_public_key = asymmetric_crypto_wrapper.MultiPublicKey(
            [key.public_key() for key in private_keys], threshold
        )
        return cls(multi_public_key, private_keys)

    def address(self) -> AccountAddress:
        """Returns the address associated with the given account"""
        return self.account_address

    def auth_key(self) -> str:
        """Returns the auth_key for the associated MultiKey"""
        return str(AccountAddress.from_key(self.multi_public_key))

    def public_key(self) -> asymmetric_crypto_wrapper.MultiPublicKey:
        """Returns the MultiKey for the associated account"""
        return self.multi_public_key

    def _signing_indices(self) -> List[int]:
        """The smallest signer set of held keys, checked to fit in a 64 KiB transaction."""
        indices = _preferred_signer_indices(
            self.multi_public_key, (index for index, _ in self.signers)
        )
        _ensure_fits_max_transaction_size(self.multi_public_key, indices)
        return indices

    def sign(self, data: bytes) -> asymmetric_crypto_wrapper.MultiSignature:
        """Sign arbitrary data with ``threshold`` of the held keys.

        :param data: The bytes to sign.
        :returns: The MultiKey signature.
        :raises TransactionTooLargeError: Before signing, if the held keys only allow a
            signer set whose signed transaction would exceed 64 KiB.
        """
        indices = self._signing_indices()
        private_keys = dict(self.signers)
        return asymmetric_crypto_wrapper.MultiSignature(
            [(index, private_keys[index].sign(data)) for index in indices],
            num_keys=len(self.multi_public_key.keys),
        )

    def sign_transaction(self, transaction: RawTransactionInternal) -> AccountAuthenticator:
        """Sign a transaction with ``threshold`` of the held keys.

        :param transaction: The raw transaction to sign.
        :returns: An AccountAuthenticator containing a MultiKey authenticator.
        """
        return AccountAuthenticator(
            MultiKeyAuthenticator(self.multi_public_key, self.sign(transaction.keyed()))
        )

    def sign_simulated_transaction(
        self, transaction: RawTransactionInternal
    ) -> AccountAuthenticator:
        """Create a simulation authenticator with zero signatures of the real sizes.

        :param transaction: The raw transaction to simulate.
        :returns: An AccountAuthenticator suitable for transaction simulation.
        :raises TransactionTooLargeError: If the signer set could never fit in 64 KiB.
        """
        keys = self.multi_public_key.keys
        signature = asymmetric_crypto_wrapper.MultiSignature(
            [(index, _simulation_signature(keys[index])) for index in self._signing_indices()],
            num_keys=len(keys),
        )
        return AccountAuthenticator(MultiKeyAuthenticator(self.multi_public_key, signature))


class RotationProofChallenge:
    type_info_account_address: AccountAddress = AccountAddress.from_str("0x1")
    type_info_module_name: str = "account"
    type_info_struct_name: str = "RotationProofChallenge"
    sequence_number: int
    originator: AccountAddress
    current_auth_key: AccountAddress
    new_public_key: asymmetric_crypto.PublicKey

    def __init__(
        self,
        sequence_number: int,
        originator: AccountAddress,
        current_auth_key: AccountAddress,
        new_public_key: asymmetric_crypto.PublicKey,
    ):
        self.sequence_number = sequence_number
        self.originator = originator
        self.current_auth_key = current_auth_key
        self.new_public_key = new_public_key

    def serialize(self, serializer: Serializer):
        self.type_info_account_address.serialize(serializer)
        serializer.str(self.type_info_module_name)
        serializer.str(self.type_info_struct_name)
        serializer.u64(self.sequence_number)
        self.originator.serialize(serializer)
        self.current_auth_key.serialize(serializer)
        serializer.struct(self.new_public_key)


class Test(unittest.TestCase):
    def test_load_and_store(self):
        file, path = tempfile.mkstemp()
        start = Account.generate()
        start.store(path)
        load = Account.load(path)

        self.assertEqual(start, load)
        # Auth key and Account address should be the same at start
        self.assertEqual(str(start.address()), start.auth_key())

    def test_key(self):
        message = b"test message"
        account = Account.generate()
        signature = account.sign(message)
        self.assertTrue(account.public_key().verify(message, signature))

    def test_rotation_proof_challenge(self):
        # Create originating account from private key.
        originating_account = Account.load_key(
            "005120c5882b0d492b3d2dc60a8a4510ec2051825413878453137305ba2d644b"
        )
        # Create target account from private key.
        target_account = Account.load_key(
            "19d409c191b1787d5b832d780316b83f6ee219677fafbd4c0f69fee12fdcdcee"
        )
        # Construct rotation proof challenge.
        rotation_proof_challenge = RotationProofChallenge(
            sequence_number=1234,
            originator=originating_account.address(),
            current_auth_key=originating_account.address(),
            new_public_key=target_account.public_key(),
        )
        # Serialize transaction.
        serializer = Serializer()
        rotation_proof_challenge.serialize(serializer)
        rotation_proof_challenge_bcs = serializer.output().hex()
        # Compare against expected bytes.
        expected_bytes = (
            "0000000000000000000000000000000000000000000000000000000000000001"
            "076163636f756e7416526f746174696f6e50726f6f664368616c6c656e6765d2"
            "0400000000000015b67a673979c7c5dfc8d9c9f94d02da35062a19dd9d218087"
            "bd9076589219c615b67a673979c7c5dfc8d9c9f94d02da35062a19dd9d218087"
            "bd9076589219c620a1f942a3c46e2a4cd9552c0f95d529f8e3b60bcd44408637"
            "9ace35e4458b9f22"
        )
        self.assertEqual(rotation_proof_challenge_bcs, expected_bytes)
