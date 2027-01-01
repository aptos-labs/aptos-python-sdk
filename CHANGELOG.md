# Aptos Python SDK Changelog

All notable changes to the Aptos Python SDK will be captured in this file. This changelog is written by hand for now.

## Unreleased

### Breaking changes

- **[Breaking Change — v2 only]**: Secp256k1 keys derived from a mnemonic, and so their account addresses, change. They were taken from the SLIP-0010 Ed25519 tree; they now use BIP-32 secp256k1, with the default path `m/44'/637'/0'/0/0`, matching the TypeScript SDK. Use the deprecated `derive_secp256k1_private_key_legacy` to move funds out of old accounts (see `MIGRATION.md`). Ed25519 keys do not change.
- **[Breaking Change — v2 only]**: Derivation paths are honoured exactly as written. Ed25519 paths must be fully hardened, and indexes must be below 2^31 without leading zeroes; such paths were silently altered before. Non-zero change indexes are now accepted.
- **[Breaking Change]**: Type tag strings are parsed strictly in v1 and v2: unbalanced brackets, trailing text and invalid identifiers raise `InvalidTypeTagError`.
- **[Breaking Change — v1 only]**: `str()` of a primitive `TypeTag` is its Move name (`u64`) rather than its placeholder value, primitive tags compare equal whatever their placeholder, and unknown variants raise `InvalidTypeTagError` instead of `NotImplementedError`.
- **[Breaking Change — v1 only]**: `ed25519.MultiSignature` rejects duplicate and negative indices, and `from_key_map` rejects fewer signatures than the threshold.
- **[Breaking Change — v1 only]**: `TransactionWorker.next_processed_transaction` also reports errors from the transaction generator and from acquiring a sequence number, whose sequence number is `None`. Outcomes arrive in order of completion.

### Added

- Signed integer type tags `i8` to `i256` (variants 12 to 17) in v1 and v2, and `signer`, `vector` and `TypeTag.from_str` in v1.
- `TransactionSubmissionError` (an `ApiError` with `txn_hash`) in v1 and v2, raised when it is unknown whether a transaction was accepted. The timeout errors now carry `txn_hash` and `last_error`.
- Single-page accessors: v1 `RestClient.account_resources_page` and `account_modules_page`, v2 `get_resources_page` and `get_modules_page`.
- v2 `AptosConfig.http_timeout_secs`, 60 seconds by default as in v1 (it was aiohttp's 5 minutes).
- v1 `IndexerClient.close`, `AccountSequenceNumber.release_sequence_number` and `AccountSequenceNumberConfig.transaction_expiration_time`.
- v1 `PackagePublisher.derive_object_address` takes the number of publishing transactions, which large packages need.

### Changed

- Submitting a transaction whose response is lost (transport error, 408 or 5xx) looks it up by its locally computed hash, and succeeds if the node has it. v1 still never resends; v2 resends the same bytes as before.
- Waiting for a transaction uses a monotonic deadline that also bounds each request. 404, 408, 429, 5xx and transport errors are polled again until then; other errors are raised at once.
- Faucet requests are only retried if they certainly had no effect (connection not made, 429, or in v1 an explicit sequence number rejection), since a retry could mint twice.
- v2 timeouts and success responses that are not JSON raise `ApiError` with status 0, and 408 is retried.
- v1 `account_resources` and `account_modules`, and v2 `get_resources` and `get_modules`, return every page, read at one ledger version. They returned only the first. `account_modules` with a `limit` still returns one page.
- v1 `PackagePublisher` uses the framework's `large_packages` module by default, found on the current network, instead of `MODULE_ADDRESS`.
- v1 `IndexerClient` reuses connections and times out after 60 seconds.

### Fixed

- v1 `TypeTag` wrote a payload after the discriminant of a primitive, which corrupted any transaction with a primitive type argument.
- v1 chunked publishing ignored the publish mode, so large object deployments and upgrades were published to the account. Unsupported modes, and modules compiled for the wrong object address, now fail before anything is submitted.
- v1 `wait_for_transaction` could report a committed transaction as failed if an extra lookup failed.
- v1 `AccountSequenceNumber` started at zero after a failed first fetch, and polled forever for a transaction that never committed. Once everything in flight has expired, it now restarts from the chain state.
- v1 `TransactionWorker` stopped silently on the first error, and one slow submission held back the rest.
- v1 `ed25519.MultiSignature` encoded signatures in the order given, which fails verification if that is not the key order. Decoding checks the bitmap, and `MultiPublicKey` checks its length.
- v2 `view_bcs` sent its arguments in a form that nodes reject, and bypassed retries and `ApiError`.
- Multi-agent and fee-payer authenticators with different numbers of secondary addresses and authenticators are rejected rather than truncated, in v1 and v2.
- v1 `IndexerClient.query` wraps every transport, status and decoding failure in `IndexerError`.
- v1 `AptosCLIWrapper`: output readers stop at end of file, the node gets its temporary directory, an exited node is detected, the health check queries the faucet, and `wait_until_operational` returns `False` on timeout.

## 0.13.2 (2026-12-11)

### Added

- `aptos_sdk.v2` `SlhDsaSha2128sPublicKey` and `SlhDsaSha2128sSignature` now have `aip80()` (`slh-dsa-sha2-128s-pub-0x...` / `slh-dsa-sha2-128s-sig-0x...`), and their `from_str` accepts the optional AIP-80 prefix (exact prefix, then the usual strict hex), matching the v1 SDK (#160).
- v1 `errors.TransactionTooLargeError` (also a `ValueError`), raised before signing when a MultiKey signature could never fit the 64 KiB maximum transaction size, as in `aptos_sdk.v2` (#160).

### Changed

- v1 `errors.InvalidKeyError` now also subclasses `ValueError` (as in `aptos_sdk.v2`), so `except ValueError` handlers keep catching checks that now raise it (#160).
- v1 `asymmetric_crypto_wrapper.MultiPublicKey` raises `InvalidKeyError` instead of a bare `ValueError` for an invalid key count or threshold (including a non-`int` threshold) (#160).
- Standardize default `max_gas_amount` to `2_000_000` across both v1 (`ClientConfig.max_gas_amount`, was `1_000_000`) and v2 (`AptosConfig.max_gas_amount`, was `200_000`), matching the TypeScript, Rust, and Go v2 Aptos SDKs (#159).
- Bump `aptos_sdk.v2` (`aptos-sdk-v2`) version to `0.2.2`.

### Fixed

- v1 `account.MultiKeyAccount` now enforces the 64 KiB maximum transaction size like `aptos_sdk.v2`: MultiKeys where no `threshold`-sized signer set could ever fit (e.g. 9-of-9 SLH-DSA-SHA2-128s, which simulated to a 71,168-byte transaction) are rejected at construction with `InvalidKeyError`, and `sign` / `sign_transaction` / `sign_simulated_transaction` raise `TransactionTooLargeError` before producing any signature if the held keys only allow a signer set that is too large. The default signer set (non-SLH keys first) is the smallest one, so it fits whenever any set does (#160).
- v1 `asymmetric_crypto_wrapper.MultiPublicKey.verify` no longer swallows the `ImportError` raised when an SLH-DSA-SHA2-128s member needs the missing optional `pqcrypto` backend (it returned `False`); it now propagates, as SingleKey and `aptos_sdk.v2` MultiKey verification do. Invalid or mismatched signatures still return `False` (#160).
- v1 `asymmetric_crypto_wrapper.MultiPublicKey` accepts a 1-of-1 MultiKey (`MIN_KEYS` is now 1), matching aptos-core `MultiKey::new`; decoding one raised `ValueError` (#160).
- `SignedTransaction` now wraps a MultiEd25519 `AccountAuthenticator` as `TransactionAuthenticator::MultiEd25519` (variant 1), matching Ed25519. A broken comparison had made it fall through to `SingleSender` (#158).

## 0.13.1 (2026-12-08)

### Added

- Restore SLIP-0010/BIP-44 mnemonic key derivation for SLH-DSA-SHA2-128s in `aptos_sdk.v2` (`SlhDsaSha2128sPrivateKey.SLIP_0010_SEED`, `SlhDsaSha2128sPrivateKey.from_derivation_path`, `SlhDsaSha2128sPrivateKey.from_derivation_path_inner`, `derive_slh_dsa_sha2_128s_private_key`, and `Account.from_mnemonic(..., slh_dsa_sha2_128s=True)`), with strict BIP-39 English wordlist and checksum validation, matching `aptos-ts-sdk` PR #1003 (#156).

### Changed

- Bump `aptos_sdk.v2` (`aptos-sdk-v2`) version to `0.2.1`.

## 0.13.0 (2026-12-04)

### Breaking changes

- **[Breaking Change — v2 only]**: `str()` / `repr()` of `aptos_sdk.v2` private keys (`Ed25519PrivateKey`, `Secp256k1PrivateKey`, `SlhDsaSha2128sPrivateKey`) no longer return the AIP-80 secret; they now render as `<ClassName>(<redacted>)` so keys cannot leak through logs, f-strings, or tracebacks. Call `key.aip80()` (or `key.hex()`) explicitly to obtain the secret.
- **[Breaking Change — v2 only]**: Key and signature hex parsing is now strict: surrounding or embedded whitespace, odd-length input, and non-hex characters are rejected, and `PublicKey.from_str` / `Signature.from_str` raise `InvalidKeyError` / `InvalidSignatureError` instead of a raw `ValueError` (both now also subclass `ValueError`, so existing `except ValueError` handlers keep working). `PrivateKey.from_hex(raw_bytes, strict=True)` now raises, since raw bytes cannot be AIP-80 compliant, and `strict=None` (the default) logs a warning recommending AIP-80 when given plain hex, matching the v1 SDK.

### Added

- Add SLH-DSA-SHA2-128s (post-quantum, AIP-137) signature support to `aptos_sdk.v2`, mirroring aptos-ts-sdk PR #802 and PR #1000: key generation, signing/verification, BCS (de)serialization (`AnyPublicKey` variant 5, `AnySignature` variant 4), AIP-80 private-key strings (`slh-dsa-sha2-128s-priv-...`), SingleKey authentication/address derivation, and `Account.generate_slh_dsa_sha2_128s()` (mnemonic key derivation is deferred until finalized). Signing/verification use the optional `pqcrypto` dependency (`pip install "aptos-sdk[slh-dsa-sha2-128s]"`, pinned to `pqcrypto>=1.0.0,<1.1`); key handling and public-key derivation are standard-library only.
- Add SLH-DSA-SHA2-128s (post-quantum, AIP-137) support to the v1 SDK: new `aptos_sdk.slh_dsa_sha2_128s` module with `PrivateKey` (48-byte `SK.seed || SK.prf || PK.seed`, AIP-80 `slh-dsa-sha2-128s-priv-` strings, strict hex parsing, redacted `str()` / `repr()`, signature self-check), `PublicKey` (32 bytes) and `Signature` (7,856 bytes) with optional `slh-dsa-sha2-128s-pub-` / `-sig-` prefixes; `AnyPublicKey` variant 5 and `AnySignature` variant 4 in `asymmetric_crypto_wrapper`; SingleKey accounts (`Account.generate_slh_dsa_sha2_128s()`, `Account.from_private_key()`, `Account.load_key()` / `Account.load()` choosing the scheme from the AIP-80 prefix) that sign raw, multi-agent, and fee-payer transactions, with 7,856-byte zero signatures for simulation; and `account.MultiKeyAccount` for K-of-N MultiKey accounts mixing Ed25519, secp256k1, and SLH-DSA-SHA2-128s keys (non-SLH keys preferred when signing). Signing/verification use the same optional `pqcrypto` backend as v2. The v1 tests reproduce the shared aptos-core signed-transaction vectors byte for byte. `pqcrypto` is now part of the `dev` extra so the tests run in CI.
- Add MultiKey (K-of-N, mixed key types) support to `aptos_sdk.v2`, matching aptos-core `MultiKey` / `MultiKeyAuthenticator`: `MultiKeyPublicKey` (alias `MultiKey`; BCS, authentication scheme `0x03`, address, verification), `MultiKeySignature` (MSB-first `BitVec` bitmap of `ceil(n/8)` bytes as aptos-core encodes it; up to 4-byte bitmaps from other SDKs decode and re-encode byte-for-byte), `MultiKeyAuthenticator` as `AccountAuthenticator` variant 3, and `MultiKeyAccount` holding any subset of Ed25519 / Secp256k1 / SLH-DSA-SHA2-128s member keys. `sign_transaction` signs raw, multi-agent and fee-payer transactions with a default signer set (non-SLH keys preferred) or explicit `indices`; `sign_simulated` / `RawTransaction.sign_simulated(multi_key)` emit correctly sized zero signatures (7,856 bytes for SLH-DSA). Signing more SLH-DSA signatures than fit in the 64 KiB maximum transaction size raises the new `TransactionTooLargeError` before signing, and accounts that could never fit a signer set are rejected. Decoding is strict: signer/bitmap count consistency, at most 32 keys/signatures, indices within the key set, enough signatures for the threshold, and matching key/signature schemes. `TransactionApi.sign` / `sign_and_submit` accept a `MultiKeyAccount`.
- Add the shared cross-SDK signed-transaction vectors (`slh_dsa_sha2_128s_signed_txn_vectors.json`, generated by aptos-core) for SingleKey SLH-DSA, fee-payer, and 2-of-2 MultiKey transactions to the v2 tests.

### Changed

- Bump `aptos_sdk.v2` (`aptos-sdk-v2`) version to `0.2.0`.
- v1 BCS `Deserializer.uleb128` now rejects non-canonical (non-minimal) ULEB128 encodings and encodings longer than 5 bytes, matching the Rust `bcs` crate and `aptos_sdk.v2`.
- v1 `asymmetric_crypto_wrapper.MultiSignature` (MultiKey signatures) now sorts signatures by signer index, rejects duplicate, negative, or out-of-range indices, accepts indices up to 31 (the 32-key MultiKey maximum, was 15), and takes an optional `num_keys` to size the bitmap as aptos-core does (`ceil(num_keys / 8)` bytes, MSB first); `MultiKeyAuthenticator` supplies it automatically. Decoding checks that the bitmap is 1 to 4 bytes and that its set bits match the number of signatures, and keeps the original bitmap length so re-encoding is byte-identical.
- `aptos_sdk.v2` BCS deserialization now rejects non-canonical (non-minimal) ULEB128 encodings, e.g. `0x80 0x00` for zero, matching the Rust `bcs` crate; such bytes could never come from a canonical encoder or be accepted on-chain.
- SLH-DSA-SHA2-128s (`aptos_sdk.v2`): pin the optional backend to `pqcrypto>=1.0.0,<1.1`, correct the module docs (`pqcrypto` 1.x is a Rust/PyO3 extension built on `backbone-sphincs`, not PQClean C bindings), document that signing is FIPS 205 hedged (randomized) because `pqcrypto` does not expose deterministic signing, and self-verify each produced signature against the derived public key (sub-millisecond) to catch a bad cached `PK.root` or backend fault.
- Update dependencies across both the root SDK and standalone `v2` package (`cryptography` 50.0.2, `aiohttp` 3.14.5, `httpx` 0.28.1, `PyNaCl` 1.6.2, `tomli` 2.5.0, `typing-extensions` 4.16.0, `bip-utils` 2.12.3, `requests` 2.34.2, `multidict` 7.2.1, `mypy` 2.4.1, `ruff` 0.17.6, `pytest` 9.2.0, `behave` 1.3.3, `coverage` 7.17.4), plus lockfile refreshes.
- CI: harden `.github/workflows/publish.yaml` with deny-all default permissions, concurrency, `main` ancestry and `pyproject.toml` version checks, v2 unit tests, and v2 mirror sync verification; pin `aikidosec-safe-chain` GitHub Action.

### Fixed

- v1 `SingleKeyAuthenticator.verify` (and so `SignedTransaction.verify` for secp256k1 SingleKey senders) always returned `False` because the signature was unwrapped twice; `asymmetric_crypto_wrapper.PublicKey.verify` now accepts both wrapped and raw signatures.
- v1 `Account.auth_key()` now works for secp256k1 accounts (it raised `InvalidKeyError`), `Account.store()` writes the explicit AIP-80 string, and `Account.load()` / `Account.load_key()` load secp256k1 keys instead of misparsing them as Ed25519.
- v1 `asymmetric_crypto_wrapper` `PublicKey`, `Signature`, `MultiPublicKey`, and the `SingleKeyAuthenticator` / `MultiKeyAuthenticator` classes now implement value equality, so decoded SingleKey/MultiKey transactions compare equal to the originals.
- Return and serialize `bytes` instead of `bytearray` in `MultiPublicKey.to_crypto_bytes` and `MultiSignature.serialize` (`aptos_sdk/ed25519.py`) for mypy 2 compatibility.

## 0.12.3 (2026-10-13)

### Changed

- Update dependencies: `urllib3` 2.8.0 (root SDK and standalone `v2` package) and `multidict` 6.9.1 (`v2`), plus lockfile refreshes.

## 0.12.2 (2026-09-18)

### Changed

- Update dependencies: `cryptography` 50.0.1 and `bip-utils` 2.12.2 (both the root SDK and the standalone `v2` package), plus a full lockfile refresh.

## 0.12.1 (2026-08-13)

### Changed

- Make e2e / localnet examples more reliable: `aggregator_value` reads both OptionalAggregator variants (aggregator table and integer, as used on localnet), REST and faucet calls retry transient 429/5xx and faucet sequence-number races, and the integration harness waits for the node and reloads network env vars after starting a localnet.
- Update dependencies: `aiohttp` 3.14.3, `h2` 4.4.1, and `cryptography` 50.0.0 (both the root SDK and the standalone `v2` package), plus a full lockfile refresh.

## 0.12.0 (2026-07-02)

### Breaking changes

- **[Breaking Change]**: Minimum supported Python is now **3.12** (was 3.10+).
- **[Breaking Change]**: Replace `python-ecdsa` (CVE-2024-23342, pure-Python) with `cryptography` (OpenSSL-backed) for secp256k1 ECDSA operations. The public API is unchanged. Note: signing now uses OpenSSL's randomized nonce instead of RFC 6979 deterministic nonce — identical (key, message) pairs will produce different valid signatures on each call. `verify()` now rejects high-S signatures to match Aptos on-chain behaviour.
- **[Breaking Change — v2 only, key derivation]**: `aptos_sdk.v2.crypto.mnemonic.derive_ed25519_private_key` and `derive_secp256k1_private_key` now require the full BIP-44 path `m/purpose'/coin'/account'/change'/address'` and read the address index from segment 5 (`parts[5]`). The previous implementation read the *change* segment (`parts[4]`) as the address index and never called `.AddressIndex(...)`, so any non-zero address index was silently ignored and **every** mnemonic-derived account collapsed onto the index-0 key. After this fix, paths with a non-zero address index will derive a different private key (and therefore a different account address) than the old, broken code did. Users with on-chain state derived from a non-zero address index under the old code must migrate; users on the canonical `m/44'/637'/0'/0'/0'` path are unaffected.

### Added

- Add **`aptos_sdk.v2`** — an async-first v2 SDK subpackage with a modern API surface (`Aptos`, `AptosConfig`, `Network`, typed APIs for accounts, coins, fungible assets, transactions, and BCS). See [`MIGRATION.md`](MIGRATION.md) for a v1→v2 guide.
- Add `SignedTransaction.hash()` to v1 and v2 — compute the committed transaction hash locally without submitting to the network.
- Add `aptos_sdk.v2.types.TypeTag.from_str` parser supporting primitives (`bool`, `u8`–`u256`, `address`, `signer`), `vector<T>`, and structs. `GeneralApi.view_bcs` now uses it, so view functions with non-struct generics (e.g. `0x1::coin::balance<u64>`) work correctly.
- Add devnet E2E smoke example (`make smoke`) covering node, faucet, transaction submission, simulation, balance reads, and indexer.
- Add automated PyPI publishing on GitHub Release via OIDC trusted publishing (see [`CONTRIBUTING.md`](CONTRIBUTING.md)).

### Changed

- Increase default `max_gas_amount` from 100,000 to 1,000,000.
- Stricter `aptos_sdk.v2.transactions.payload.ModuleId.from_str` — rejects malformed inputs (wrong number of `::` separators, empty address, or empty module name) at parse time instead of failing later during BCS serialization.
- Stricter `aptos_sdk.async_client.IndexerClient.query` exception scope — only wraps known transport / decoding errors (`aiohttp.ClientError`, `asyncio.TimeoutError`, `json.JSONDecodeError`, `UnicodeDecodeError`) into `IndexerError`. Caller bugs (`TypeError`, `AttributeError`, etc.) propagate unchanged.
- `aptos_sdk.v2` balance queries use the REST API to support both legacy coins and fungible assets.
- BCS serialization, transaction signing, and type-tag parsing performance optimizations.
- Migrate build tooling from Poetry to **uv** + **hatchling**; lint/format with **ruff** and **mypy**.
- Apply ruff formatting across `aptos_sdk`, `examples`, and `features` stubs (enforced by CI `make fmt` gate).
- Update dependencies for vulnerability fixes (`aiohttp`, `urllib3`, `PyNaCl`, `cryptography`, `requests`).
- Adopt the Innovation-Enabling Source Code License from aptos-core.
- CI: test against Python 3.12 and 3.13; pin GitHub Actions; add Codecov v1/v2 coverage flags and v2-mirror sync enforcement; replace devnet examples CI with comprehensive localnet testing.

## 0.11.0

- **[Breaking Change]**: `ed25519` and `secp256k1` private key's `__str__` will now return the AIP-80 compliant string
- `PrivateKey.format_private_key` can now format a AIP-80 compliant private key
- Removed strictness warnnings for `PrivateKey.parse_hex_input`
- Make HTTP2 default
- Update all dependencies
- Add ability for `account_balance` with other coins
- Upgrade to Poetry 2.1.3

## 0.10.0

- Added support for deserialize RawTransactionWithData
- Added support for AIP-80 compliance for Ed25519 and Secp256k1 private keys.
- Added helper functions for AIP-80 including `PrivateKey.format_private_key` and `PrivateKey.parse_hex_input`

## 0.9.2
- Fix MultiKeyAuthenicator serialization and deserialization with tests

## 0.9.1
- For `account_sequence_number`, return 0 if account has yet to be created to better support sponsored transactions create account if not exists
- For `account_balance`, Use `0x1::coin::balance` instead of reading the resource

## 0.9.0
- Add Multikey support for Python, with an example
- Deprecate and remove non-BCS transaction submission
- Set max Uleb128 to MAX_U32
- Add Behave behavioral specifications for BCS and AccountAddress

## 0.8.6
- add client for graphql indexer service with light demo in coin transfer
- add mypy to ignore missing types for graphql and ecdsa
- remove `<4.0` requirement for python as this invariant blocks updates unnecessarily, for example, httpx was several versions behind
- remove h2 as it doesn't seem to be directly used
- add py.typed so that projects can add type checking when using the sdk
- fix tables api -- there was an extra `base_url`
- ClientConfig updates for bearer token
- Identified a TypeTag parsing issue where nested types weren't wrapped with TypeTag

## 0.8.1
- Improve TypeTag parsing for nested types
- Add BCS and String-based (JSON) view functions
- Added thorough documentation

## 0.8.0
- Add support for SingleKeyAuthenicatoin component of AIP-55
- Add support for Secp256k1 Ecdsa of AIP-49
- Add support for Sponsored transactions of AIP-39 and AIP-53
- Improved support for MultiEd25519

## 0.7.0
- **[Breaking Change]**: The `from_str` function on `AccountAddress` has been updated to conform to the strict parsing described by [AIP-40](https://github.com/aptos-foundation/AIPs/blob/main/aips/aip-40.md). For the relaxed parsing behavior of this function prior to this change, use `AccountAddress.from_str_relaxed`.
- **[Breaking Change]**: Rewrote the large package publisher to support large modules too
- **[Breaking Change]**: Delete sync client
- **[Breaking Change]**: Removed the `hex` function from `AccountAddress`. Instead of `addr.hex()` use `str(addr)`.
- **[Breaking Change]**: The string representation of `AccountAddress` now conforms to [AIP-40](https://github.com/aptos-foundation/AIPs/blob/main/aips/aip-40.md).
- **[Breaking Change]**: `AccountAddress.from_hex` and `PrivateKey.from_hex` have been renamed to `from_str`.
- Port remaining sync examples to async (hello-blockchain, multisig, your-coin)
- Updated token client to use events to acquire minted tokens
- Update many dependencies and set Python 3.8.1 as the minimum requirement
- Add support for an experimental chunked uploader
- Add experimental support for the Aptos CLI enabling local end-to-end testing, package building, and package integration tests

## 0.6.4
- Change sync client library from httpX to requests due to latency concerns.

## 0.6.2
- Added custom header "x-aptos-client" to both sync/async RestClient

## 0.6.1
- Updated package manifest.

## 0.6.0
- Add token client.
- Add support for generating account addresses.
- Add support for http2
- Add async client
