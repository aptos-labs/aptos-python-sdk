# Copyright © Aptos Foundation
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import unittest
from typing import List, Tuple, cast

from nacl.signing import SigningKey, VerifyKey

from . import asymmetric_crypto
from .bcs import Deserializer, Serializer
from .errors import InvalidKeyError, InvalidSignatureError


class PrivateKey(asymmetric_crypto.PrivateKey):
    LENGTH: int = 32

    key: SigningKey

    def __init__(self, key: SigningKey):
        self.key = key

    def __eq__(self, other: object):
        if not isinstance(other, PrivateKey):
            return NotImplemented
        return self.key == other.key

    def __str__(self):
        return self.aip80()

    @classmethod
    def from_hex(cls, value: str | bytes, strict: bool | None = None) -> PrivateKey:
        """
        Parse a HexInput that may be a hex string, bytes, or an AIP-80 compliant string to a private key.

        :param value: A hex string, byte array, or AIP-80 compliant string.
        :param strict: If true, the value MUST be compliant with AIP-80.
        :return: Parsed Ed25519 private key.
        """
        return cls(
            SigningKey(
                cls.parse_hex_input(value, asymmetric_crypto.PrivateKeyVariant.Ed25519, strict)
            )
        )

    @classmethod
    def from_str(cls, value: str, strict: bool | None = None) -> PrivateKey:
        """
        Parse a HexInput that may be a hex string or an AIP-80 compliant string to a private key.

        :param value: A hex string or AIP-80 compliant string.
        :param strict: If true, the value MUST be compliant with AIP-80.
        :return: Parsed Ed25519 private key.
        """
        return cls.from_hex(value, strict)

    def hex(self) -> str:
        return f"0x{self.key.encode().hex()}"

    def aip80(self) -> str:
        return PrivateKey.format_private_key(
            self.hex(), asymmetric_crypto.PrivateKeyVariant.Ed25519
        )

    def public_key(self) -> PublicKey:
        return PublicKey(self.key.verify_key)

    @classmethod
    def random(cls) -> PrivateKey:
        return cls(SigningKey.generate())

    def sign(self, data: bytes) -> Signature:
        return Signature(self.key.sign(data).signature)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> PrivateKey:
        key = deserializer.to_bytes()
        if len(key) != PrivateKey.LENGTH:
            raise InvalidKeyError("Length mismatch")

        return cls(SigningKey(key))

    def serialize(self, serializer: Serializer):
        serializer.to_bytes(self.key.encode())


class PublicKey(asymmetric_crypto.PublicKey):
    LENGTH: int = 32

    key: VerifyKey

    def __init__(self, key: VerifyKey):
        self.key = key

    def __eq__(self, other: object):
        if not isinstance(other, PublicKey):
            return NotImplemented
        return self.key == other.key

    def __str__(self) -> str:
        return f"0x{self.key.encode().hex()}"

    @classmethod
    def from_str(cls, value: str) -> PublicKey:
        if value[0:2] == "0x":
            value = value[2:]
        return cls(VerifyKey(bytes.fromhex(value)))

    def verify(self, data: bytes, signature: asymmetric_crypto.Signature) -> bool:
        try:
            signature = cast(Signature, signature)
            self.key.verify(data, signature.data())
        except Exception:
            return False
        return True

    def to_crypto_bytes(self) -> bytes:
        return self.key.encode()

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> PublicKey:
        key = deserializer.to_bytes()
        if len(key) != PublicKey.LENGTH:
            raise InvalidKeyError("Length mismatch")

        return cls(VerifyKey(key))

    def serialize(self, serializer: Serializer):
        serializer.to_bytes(self.key.encode())


class MultiPublicKey(asymmetric_crypto.PublicKey):
    keys: List[PublicKey]
    threshold: int

    MIN_KEYS = 2
    MAX_KEYS = 32
    MIN_THRESHOLD = 1

    def __init__(self, keys: List[PublicKey], threshold: int):
        if not (self.MIN_KEYS <= len(keys) <= self.MAX_KEYS):
            raise ValueError(f"Must have between {self.MIN_KEYS} and {self.MAX_KEYS} keys.")
        if not (self.MIN_THRESHOLD <= threshold <= len(keys)):
            raise ValueError(f"Threshold must be between {self.MIN_THRESHOLD} and {len(keys)}.")

        self.keys = keys
        self.threshold = threshold

    def __str__(self) -> str:
        return f"{self.threshold}-of-{len(self.keys)} Multi-Ed25519 public key"

    def verify(self, data: bytes, signature: asymmetric_crypto.Signature) -> bool:
        try:
            signatures = cast(MultiSignature, signature)
            if self.threshold > len(signatures.signatures):
                return False

            for idx, signature in signatures.signatures:
                if len(self.keys) <= idx:
                    return False
                if not self.keys[idx].verify(data, signature):
                    return False
        except Exception:
            return False
        return True

    @classmethod
    def from_crypto_bytes(cls, indata: bytes) -> MultiPublicKey:
        total_keys, remainder = divmod(len(indata), PublicKey.LENGTH)
        if remainder != 1:
            raise InvalidKeyError("Length mismatch")
        keys: List[PublicKey] = []
        for idx in range(total_keys):
            start = idx * PublicKey.LENGTH
            end = (idx + 1) * PublicKey.LENGTH
            keys.append(PublicKey(VerifyKey(indata[start:end])))
        threshold = indata[-1]
        return cls(keys, threshold)

    def to_crypto_bytes(self) -> bytes:
        key_bytes = bytearray()
        for key in self.keys:
            key_bytes.extend(key.to_crypto_bytes())
        key_bytes.append(self.threshold)
        return bytes(key_bytes)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> MultiPublicKey:
        indata = deserializer.to_bytes()
        return cls.from_crypto_bytes(indata)

    def serialize(self, serializer: Serializer):
        serializer.to_bytes(self.to_crypto_bytes())


class Signature(asymmetric_crypto.Signature):
    LENGTH: int = 64

    signature: bytes

    def __init__(self, signature: bytes):
        self.signature = signature

    def __eq__(self, other: object):
        if not isinstance(other, Signature):
            return NotImplemented
        return self.signature == other.signature

    def __str__(self) -> str:
        return f"0x{self.signature.hex()}"

    def data(self) -> bytes:
        return self.signature

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> Signature:
        signature = deserializer.to_bytes()
        if len(signature) != Signature.LENGTH:
            raise InvalidSignatureError("Length mismatch")

        return cls(signature)

    @classmethod
    def from_str(cls, value: str) -> Signature:
        if value[0:2] == "0x":
            value = value[2:]
        return cls(bytes.fromhex(value))

    def serialize(self, serializer: Serializer):
        serializer.to_bytes(self.signature)


class MultiSignature(asymmetric_crypto.Signature):
    signatures: List[Tuple[int, Signature]]
    BITMAP_NUM_OF_BYTES: int = 4

    def __init__(self, signatures: List[Tuple[int, Signature]]):
        """Signatures are paired with the index of their key, and are sorted by it."""
        indices = [index for index, _ in signatures]
        if any(index >= self.BITMAP_NUM_OF_BYTES * 8 for index in indices):
            raise ValueError("bitmap value exceeds maximum value")
        if any(index < 0 for index in indices):
            raise ValueError("signer index must not be negative")
        if len(set(indices)) != len(indices):
            raise ValueError("signer indices must be unique")
        self.signatures = sorted(signatures, key=lambda signature: signature[0])

    def __eq__(self, other: object):
        if not isinstance(other, MultiSignature):
            return NotImplemented
        return self.signatures == other.signatures

    def __str__(self) -> str:
        return f"{self.signatures}"

    @classmethod
    def from_key_map(
        cls,
        public_key: MultiPublicKey,
        signatures_map: List[Tuple[PublicKey, Signature]],
    ) -> MultiSignature:
        """
        Compose the signatures of several keys. Exactly as many as the threshold are kept, those with
        the lowest key indices; fewer are rejected.
        """
        signatures = cls(
            [(public_key.keys.index(key), signature) for key, signature in signatures_map]
        ).signatures
        if len(signatures) < public_key.threshold:
            raise ValueError(
                f"Need {public_key.threshold} signatures to meet the threshold, got {len(signatures)}"
            )
        return cls(signatures[: public_key.threshold])

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> MultiSignature:
        signature_bytes = deserializer.to_bytes()
        count = len(signature_bytes) // Signature.LENGTH
        if count * Signature.LENGTH + MultiSignature.BITMAP_NUM_OF_BYTES != len(signature_bytes):
            raise ValueError("MultiSignature length is invalid")

        bitmap = int.from_bytes(signature_bytes[-4:], "big")
        if bitmap.bit_count() != count:
            raise ValueError("MultiSignature bitmap does not match the number of signatures")

        current = 0
        position = 0
        signatures = []
        while current < count:
            to_check = 1 << (31 - position)
            if to_check & bitmap:
                left = current * Signature.LENGTH
                signature = Signature(signature_bytes[left : left + Signature.LENGTH])
                signatures.append((position, signature))
                current += 1
            position += 1

        return cls(signatures)

    def serialize(self, serializer: Serializer):
        signature_bytes = bytearray()
        bitmap = 0

        for signature in self.signatures:
            shift = 31 - signature[0]
            bitmap = bitmap | (1 << shift)
            signature_bytes.extend(signature[1].data())

        signature_bytes.extend(bitmap.to_bytes(MultiSignature.BITMAP_NUM_OF_BYTES, "big"))
        serializer.to_bytes(bytes(signature_bytes))


class Test(unittest.TestCase):
    def test_private_key_from_str(self):
        private_key_hex = PrivateKey.from_str(
            "0x4e5e3be60f4bbd5e98d086d932f3ce779ff4b58da99bf9e5241ae1212a29e5fe", False
        )
        private_key_with_prefix = PrivateKey.from_str(
            "ed25519-priv-0x4e5e3be60f4bbd5e98d086d932f3ce779ff4b58da99bf9e5241ae1212a29e5fe",
            True,
        )
        private_key_bytes = PrivateKey.from_hex(
            bytes.fromhex("4e5e3be60f4bbd5e98d086d932f3ce779ff4b58da99bf9e5241ae1212a29e5fe"),
            False,
        )
        self.assertEqual(
            private_key_hex.hex(),
            private_key_with_prefix.hex(),
            private_key_bytes.hex(),
        )

    def test_private_key_aip80_formatting(self):
        private_key_with_prefix = (
            "ed25519-priv-0x4e5e3be60f4bbd5e98d086d932f3ce779ff4b58da99bf9e5241ae1212a29e5fe"
        )
        self.assertEqual(
            str(PrivateKey.from_str(private_key_with_prefix, True)),
            private_key_with_prefix,
        )

    def test_sign_and_verify(self):
        in_value = b"test_message"

        private_key = PrivateKey.random()
        public_key = private_key.public_key()

        signature = private_key.sign(in_value)
        self.assertTrue(public_key.verify(in_value, signature))

    def test_private_key_serialization(self):
        private_key = PrivateKey.random()
        ser = Serializer()

        private_key.serialize(ser)
        ser_private_key = PrivateKey.deserialize(Deserializer(ser.output()))
        self.assertEqual(private_key, ser_private_key)

    def test_public_key_serialization(self):
        private_key = PrivateKey.random()
        public_key = private_key.public_key()

        ser = Serializer()
        public_key.serialize(ser)
        ser_public_key = PublicKey.deserialize(Deserializer(ser.output()))
        self.assertEqual(public_key, ser_public_key)

    def test_signature_key_serialization(self):
        private_key = PrivateKey.random()
        in_value = b"another_message"
        signature = private_key.sign(in_value)

        ser = Serializer()
        signature.serialize(ser)
        ser_signature = Signature.deserialize(Deserializer(ser.output()))
        self.assertEqual(signature, ser_signature)

    def test_multisig(self):
        # Generate signatory private keys.
        private_key_1 = PrivateKey.from_str(
            "ed25519-priv-0x4e5e3be60f4bbd5e98d086d932f3ce779ff4b58da99bf9e5241ae1212a29e5fe"
        )
        private_key_2 = PrivateKey.from_str(
            "ed25519-priv-0x1e70e49b78f976644e2c51754a2f049d3ff041869c669523ba95b172c7329901"
        )
        # Generate multisig public key with threshold of 1.
        multisig_public_key = MultiPublicKey(
            [private_key_1.public_key(), private_key_2.public_key()], 1
        )
        # Get public key BCS representation.
        serializer = Serializer()
        multisig_public_key.serialize(serializer)
        public_key_bcs = serializer.output().hex()
        # Check against expected BCS representation.
        expected_public_key_bcs = (
            "41754bb6a4720a658bdd5f532995955db0971ad3519acbde2f1149c3857348006c"
            "1634cd4607073f2be4a6f2aadc2b866ddb117398a675f2096ed906b20e0bf2c901"
        )
        self.assertEqual(public_key_bcs, expected_public_key_bcs)
        # Get public key bytes representation.
        public_key_bytes = multisig_public_key.to_bytes()
        # Convert back to multisig class instance from bytes.
        multisig_public_key = MultiPublicKey.from_bytes(public_key_bytes)
        # Get public key BCS representation.
        serializer = Serializer()
        multisig_public_key.serialize(serializer)
        public_key_bcs = serializer.output().hex()
        # Assert BCS representation is the same.
        self.assertEqual(public_key_bcs, expected_public_key_bcs)
        # Have one signer sign arbitrary message.
        signature = private_key_2.sign(b"multisig")
        # Compose multisig signature.
        multisig_signature = MultiSignature.from_key_map(
            multisig_public_key, [(private_key_2.public_key(), signature)]
        )
        # Get signature BCS representation.
        serializer = Serializer()
        multisig_signature.serialize(serializer)
        multisig_signature_bcs = serializer.output().hex()
        # Check against expected BCS representation.
        expected_multisig_signature_bcs = (
            "4402e90d8f300d79963cb7159ffa6f620f5bba4af5d32a7176bfb5480b43897cf"
            "4886bbb4042182f4647c9b04f02dbf989966f0facceec52d22bdcc7ce631bfc0c"
            "40000000"
        )
        self.assertEqual(multisig_signature_bcs, expected_multisig_signature_bcs)
        deserializer = Deserializer(bytes.fromhex(expected_multisig_signature_bcs))
        multisig_signature_deserialized = deserializer.struct(MultiSignature)
        self.assertEqual(multisig_signature_deserialized, multisig_signature)

        self.assertTrue(multisig_public_key.verify(b"multisig", multisig_signature))

    def test_multisig_range_checks(self):
        # Generate public keys.
        keys = [PrivateKey.random().public_key() for x in range(MultiPublicKey.MAX_KEYS + 1)]
        # Verify failure for initializing multisig instance with too few keys.
        with self.assertRaisesRegex(ValueError, "Must have between 2 and 32 keys."):
            MultiPublicKey([keys[0]], 1)
        # Verify failure for initializing multisig instance with too many keys.
        with self.assertRaisesRegex(ValueError, "Must have between 2 and 32 keys."):
            MultiPublicKey(keys, 1)
        # Verify failure for initializing multisig instance with small threshold.
        with self.assertRaisesRegex(ValueError, "Threshold must be between 1 and 4."):
            MultiPublicKey(keys[0:4], 0)
        # Verify failure for initializing multisig instance with large threshold.
        with self.assertRaisesRegex(ValueError, "Threshold must be between 1 and 4."):
            MultiPublicKey(keys[0:4], 5)
        # Verify failure for initializing from bytes with too few keys.
        with self.assertRaisesRegex(ValueError, "Must have between 2 and 32 keys."):
            MultiPublicKey.from_bytes(MultiPublicKey([keys[0]], 1).to_bytes())
        # Verify failure for initializing from bytes with too many keys.
        with self.assertRaisesRegex(ValueError, "Must have between 2 and 32 keys."):
            MultiPublicKey.from_bytes(MultiPublicKey(keys, 1).to_bytes())
        # Verify failure for initializing from bytes with small threshold.
        with self.assertRaisesRegex(ValueError, "Threshold must be between 1 and 4."):
            MultiPublicKey.from_bytes(MultiPublicKey(keys[0:4], 0).to_bytes())
        # Verify failure for initializing from bytes with large threshold.
        with self.assertRaisesRegex(ValueError, "Threshold must be between 1 and 4."):
            MultiPublicKey.from_bytes(MultiPublicKey(keys[0:4], 5).to_bytes())

    def _three_signers(self, threshold: int):
        keys = [PrivateKey.random() for _ in range(3)]
        public_key = MultiPublicKey([key.public_key() for key in keys], threshold)
        return public_key, [(key.public_key(), key.sign(b"multisig")) for key in keys]

    def test_multisig_signatures_are_ordered_by_index(self):
        public_key, signed = self._three_signers(2)
        forward = MultiSignature.from_key_map(public_key, [signed[0], signed[2]])
        reverse = MultiSignature.from_key_map(public_key, [signed[2], signed[0]])
        self.assertEqual(reverse.to_bytes(), forward.to_bytes())
        self.assertEqual(reverse.to_bytes()[-4:], bytes([0b10100000, 0, 0, 0]))
        decoded = MultiSignature.from_bytes(reverse.to_bytes())
        self.assertTrue(public_key.verify(b"multisig", decoded))

    def test_multisig_keeps_exactly_the_threshold(self):
        public_key, signed = self._three_signers(2)
        signature = MultiSignature.from_key_map(public_key, signed[::-1])
        self.assertEqual([index for index, _ in signature.signatures], [0, 1])
        with self.assertRaisesRegex(ValueError, "threshold"):
            MultiSignature.from_key_map(public_key, signed[:1])

    def test_multisig_rejects_bad_indices(self):
        _, signed = self._three_signers(2)
        signature = signed[0][1]
        for indices in ([0, 0], [-1], [32]):
            with self.assertRaises(ValueError):
                MultiSignature([(index, signature) for index in indices])

    def test_multisig_rejects_mismatched_bitmap(self):
        _, signed = self._three_signers(2)
        for bitmap in (0, 0b11 << 30, 0xFFFFFFFF):
            ser = Serializer()
            ser.to_bytes(signed[0][1].data() + bitmap.to_bytes(4, "big"))
            with self.assertRaises(ValueError):
                MultiSignature.from_bytes(ser.output())

    def test_multi_public_key_rejects_bad_length(self):
        public_key, _ = self._three_signers(1)
        data = public_key.to_crypto_bytes()
        self.assertEqual(MultiPublicKey.from_crypto_bytes(data).keys, public_key.keys)
        for malformed in (b"", data[:-1], data[:-1] + bytes([0]) + data[-1:]):
            with self.assertRaises(InvalidKeyError):
                MultiPublicKey.from_crypto_bytes(malformed)
