# Copyright © Aptos Foundation
# SPDX-License-Identifier: Apache-2.0


class AptosSDKError(Exception):
    """Base exception for the Aptos SDK."""


class BcsError(AptosSDKError):
    """Base exception for BCS serialization/deserialization errors."""


class DeserializationError(BcsError):
    """Raised when BCS deserialization fails."""


class SerializationError(BcsError):
    """Raised when BCS serialization fails due to invalid input."""


class InvalidKeyError(AptosSDKError, ValueError):
    """Raised when a cryptographic key is invalid or has an unexpected format.

    Also a ``ValueError`` (as in ``aptos_sdk.v2``) so ``except ValueError`` handlers written
    for checks that used to raise a bare ``ValueError`` keep working.
    """


class InvalidSignatureError(AptosSDKError):
    """Raised when a cryptographic signature is invalid or has an unexpected format."""


class InvalidTypeError(AptosSDKError):
    """Raised when an unexpected or unsupported type variant is encountered."""


class InvalidTypeTagError(InvalidTypeError, ValueError):
    """Raised when a type tag string or encoding is malformed."""


class TransactionTooLargeError(AptosSDKError, ValueError):
    """Raised before signing when a signed transaction could never fit the size limit.

    Aptos rejects signed transactions larger than 64 KiB (``EXCEEDED_MAX_TRANSACTION_SIZE``);
    with ~7.9 KB per SLH-DSA-SHA2-128s signature, a MultiKey signature can hold at most 8.
    """

    def __init__(self, size_lower_bound: int, max_size: int, detail: str = ""):
        self.size_lower_bound = size_lower_bound
        self.max_size = max_size
        prefix = f"{detail}: " if detail else ""
        super().__init__(
            f"{prefix}the signed transaction would be at least {size_lower_bound} bytes, "
            f"exceeding the {max_size}-byte maximum transaction size"
        )


class TransactionWorkerError(AptosSDKError):
    """Raised when the TransactionWorker encounters a state error."""
