"""Example: K-of-N MultiKey account mixing Ed25519, Secp256k1 and SLH-DSA keys.

Creates a 2-of-3 MultiKey account [Ed25519, Secp256k1, SLH-DSA-SHA2-128s],
simulates a transfer, then signs it twice: once with the default signer set
(non-SLH keys are preferred: small, fast signatures) and once explicitly with
the post-quantum key.

SLH-DSA signing requires ``pip install "aptos-sdk-v2[slh-dsa-sha2-128s]"`` and
a network with the SLH_DSA_SHA2_128S_SIGNATURE feature enabled. Each SLH-DSA
signature is 7,856 bytes, so at most 8 fit in a 64 KiB transaction; the SDK
raises ``TransactionTooLargeError`` before signing if a signer set needs more.
"""

import asyncio

from aptos_sdk_v2 import Account, Aptos, AptosConfig, MultiKeyAccount, Network
from aptos_sdk_v2.bcs import Serializer
from aptos_sdk_v2.crypto import (
    Ed25519PrivateKey,
    MultiKeyPublicKey,
    Secp256k1PrivateKey,
    SlhDsaSha2128sPrivateKey,
)
from aptos_sdk_v2.transactions import (
    EntryFunction,
    SignedTransaction,
    TransactionArgument,
    TransactionPayload,
)


async def main():
    config = AptosConfig(network=Network.DEVNET)
    async with Aptos(config) as aptos:
        keys = [
            Ed25519PrivateKey.generate(),
            Secp256k1PrivateKey.generate(),
            SlhDsaSha2128sPrivateKey.generate(),
        ]
        multi_key = MultiKeyPublicKey([k.public_key() for k in keys], signatures_required=2)
        # Any subset of the member keys can be held; signing needs 2 of them.
        account = MultiKeyAccount(multi_key, keys)
        bob = Account.generate()
        print(f"MultiKey account (2-of-3): {account.address}")
        print(f"Bob:                       {bob.address}")

        await aptos.faucet.fund_account(account.address, 1_000_000_000)

        payload = TransactionPayload(
            EntryFunction.natural(
                "0x1::aptos_account",
                "transfer",
                [],
                [
                    TransactionArgument(bob.address, Serializer.struct),
                    TransactionArgument(1_000, Serializer.u64),
                ],
            )
        )

        # Simulation uses zero signatures of the real sizes for the signer set.
        raw_txn = await aptos.transaction.build(sender=account.address, payload=payload)
        print(f"\nSimulating with signers {account.default_indices()}...")
        result = await aptos.transaction.simulate(raw_txn, multi_key)
        print(f"Simulated gas used: {result[0]['gas_used']}")

        # Default signer set: Ed25519 + Secp256k1.
        txn_hash = await aptos.transaction.sign_and_submit(raw_txn, account)
        await aptos.transaction.wait_for_transaction(txn_hash)
        print(f"\nSigned with indices {account.default_indices()}: {txn_hash}")

        # Explicit signer set including the post-quantum key.
        raw_txn = await aptos.transaction.build(sender=account.address, payload=payload)
        authenticator = account.sign_transaction(raw_txn, indices=[0, 2])
        txn_hash = await aptos.transaction.submit(SignedTransaction(raw_txn, authenticator))
        await aptos.transaction.wait_for_transaction(txn_hash)
        print(f"Signed with indices [0, 2] (Ed25519 + SLH-DSA): {txn_hash}")


if __name__ == "__main__":
    asyncio.run(main())
