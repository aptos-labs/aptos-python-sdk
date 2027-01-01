"""Error hierarchy for the Aptos Python SDK v2."""

from __future__ import annotations


class AptosError(Exception):
    """Base exception for all Aptos SDK errors."""


# --- API errors ---


class ApiError(AptosError):
    """Raised when the Aptos REST API returns an error response."""

    def __init__(self, message: str, status_code: int) -> None:
        self.status_code = status_code
        super().__init__(f"API error {status_code}: {message}")


class AccountNotFoundError(ApiError):
    """Raised when an account does not exist on-chain."""

    def __init__(self, address: str) -> None:
        super().__init__(f"Account not found: {address}", 404)


class ResourceNotFoundError(ApiError):
    """Raised when a resource does not exist on an account."""

    def __init__(self, address: str, resource_type: str) -> None:
        super().__init__(f"Resource {resource_type} not found on {address}", 404)


# --- Transaction errors ---


class TransactionError(AptosError):
    """Base exception for transaction-related errors."""


class TransactionSubmissionError(TransactionError, ApiError):
    """Raised when it is unknown whether the node accepted a submitted transaction.

    The response was lost (transport error, timeout, or 5xx) and the transaction could not be
    found by hash. It may still commit until it expires, so check ``txn_hash`` before building
    a replacement.
    """

    def __init__(self, txn_hash: str, last_error: ApiError) -> None:
        self.txn_hash = txn_hash
        self.last_error = last_error
        super().__init__(
            f"the outcome of submitting {txn_hash} is unknown, and it may still commit: "
            f"{last_error}",
            last_error.status_code,
        )


class TransactionTimeoutError(TransactionError):
    """Raised when waiting for a transaction exceeds the timeout.

    The transaction has not necessarily failed: it can still commit until it expires.
    ``last_error`` is the error of the last poll, or ``None`` if that poll got a response.
    """

    def __init__(self, txn_hash: str, last_error: Exception | None = None) -> None:
        self.txn_hash = txn_hash
        self.last_error = last_error
        detail = f" (last error: {last_error})" if last_error is not None else ""
        super().__init__(f"Transaction {txn_hash} timed out{detail}")


class TransactionFailedError(TransactionError):
    """Raised when a transaction is committed but failed execution."""

    def __init__(self, txn_hash: str, vm_status: str) -> None:
        self.txn_hash = txn_hash
        self.vm_status = vm_status
        super().__init__(f"Transaction {txn_hash} failed: {vm_status}")


class TransactionTooLargeError(TransactionError):
    """Raised before signing when a transaction cannot fit the on-chain size limit.

    Aptos rejects signed transactions larger than 64 KiB
    (``EXCEEDED_MAX_TRANSACTION_SIZE``); with ~7.9 KB per SLH-DSA-SHA2-128s
    signature, a MultiKey signature can hold at most 8 of them.
    """

    def __init__(self, size_lower_bound: int, max_size: int, detail: str = "") -> None:
        self.size_lower_bound = size_lower_bound
        self.max_size = max_size
        prefix = f"{detail}: " if detail else ""
        super().__init__(
            f"{prefix}the signed transaction would be at least {size_lower_bound} bytes, "
            f"exceeding the {max_size}-byte maximum transaction size"
        )


# --- BCS errors ---


class BcsError(AptosError):
    """Base exception for BCS serialization/deserialization errors."""


class BcsSerializationError(BcsError):
    """Raised when BCS serialization fails due to invalid input."""


class BcsDeserializationError(BcsError):
    """Raised when BCS deserialization fails."""


# --- Crypto errors ---


class CryptoError(AptosError):
    """Base exception for cryptographic errors."""


class InvalidKeyError(CryptoError, ValueError):
    """Raised when a cryptographic key is invalid or has an unexpected format.

    Also a ``ValueError`` so pre-existing ``except ValueError`` handlers keep working.
    """


class InvalidSignatureError(CryptoError, ValueError):
    """Raised when a cryptographic signature is invalid.

    Also a ``ValueError`` so pre-existing ``except ValueError`` handlers keep working.
    """


class InvalidMnemonicError(CryptoError):
    """Raised when a mnemonic phrase is invalid."""


# --- Type errors ---


class InvalidAddressError(AptosError):
    """Raised when an account address string is malformed."""


class InvalidTypeTagError(AptosError):
    """Raised when a type tag string cannot be parsed."""
