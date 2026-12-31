# Copyright © Aptos Foundation
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import typing
import unittest
from functools import lru_cache
from typing import List, Tuple

from .account_address import AccountAddress
from .bcs import Deserializable, Deserializer, Serializable, Serializer

# Maps variant discriminant to the canonical Move type name. Only primitive
# variants appear here; VectorTag and StructTag have their own __str__.
_PRIMITIVE_TYPE_NAMES: typing.Dict[int, str] = {}


class TypeTag(Deserializable, Serializable):
    """TypeTag represents a primitive in Move."""

    BOOL: int = 0
    U8: int = 1
    U64: int = 2
    U128: int = 3
    ACCOUNT_ADDRESS: int = 4
    SIGNER: int = 5
    VECTOR: int = 6
    STRUCT: int = 7
    U16: int = 8
    U32: int = 9
    U256: int = 10

    value: typing.Any

    def __init__(self, value: typing.Any):
        self.value = value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, TypeTag):
            return NotImplemented
        variant = self.value.variant()
        if variant != other.value.variant():
            return False
        # Primitive variants carry no BCS payload, so two TypeTags with the
        # same primitive variant are the same Move type regardless of any
        # placeholder value the tag was constructed with.
        if variant in _PRIMITIVE_TYPE_NAMES:
            return True
        return self.value == other.value

    def __str__(self):
        # Primitive variants render as their Move type name, not their
        # placeholder value. VectorTag and StructTag provide their own.
        name = _PRIMITIVE_TYPE_NAMES.get(self.value.variant())
        return name if name is not None else self.value.__str__()

    def __repr__(self):
        return self.__str__()

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> TypeTag:
        variant = deserializer.uleb128()
        # Primitive variants carry no BCS payload after the discriminant,
        # so the wrapped tag is built with a placeholder value.
        if variant == TypeTag.BOOL:
            return cls(BoolTag(False))
        elif variant == TypeTag.U8:
            return cls(U8Tag(0))
        elif variant == TypeTag.U16:
            return cls(U16Tag(0))
        elif variant == TypeTag.U32:
            return cls(U32Tag(0))
        elif variant == TypeTag.U64:
            return cls(U64Tag(0))
        elif variant == TypeTag.U128:
            return cls(U128Tag(0))
        elif variant == TypeTag.U256:
            return cls(U256Tag(0))
        elif variant == TypeTag.ACCOUNT_ADDRESS:
            return cls(AccountAddressTag(AccountAddress(b"\x00" * 32)))
        elif variant == TypeTag.SIGNER:
            return cls(SignerTag())
        elif variant == TypeTag.VECTOR:
            return cls(VectorTag.deserialize(deserializer))
        elif variant == TypeTag.STRUCT:
            return cls(StructTag.deserialize(deserializer))
        raise NotImplementedError

    def serialize(self, serializer: Serializer):
        serializer.uleb128(self.value.variant())
        # Primitive variants (bool, u8 to u256, address, signer) are pure
        # discriminants in the BCS TypeTag encoding. Only vector and
        # struct write a payload after the variant index.
        if isinstance(self.value, (VectorTag, StructTag)):
            serializer.struct(self.value)


_PRIMITIVE_TYPE_NAMES.update(
    {
        TypeTag.BOOL: "bool",
        TypeTag.U8: "u8",
        TypeTag.U16: "u16",
        TypeTag.U32: "u32",
        TypeTag.U64: "u64",
        TypeTag.U128: "u128",
        TypeTag.U256: "u256",
        TypeTag.ACCOUNT_ADDRESS: "address",
        TypeTag.SIGNER: "signer",
    }
)


class BoolTag(Deserializable, Serializable):
    value: bool

    def __init__(self, value: bool):
        self.value = value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, BoolTag):
            return NotImplemented
        return self.value == other.value

    def __str__(self):
        return self.value.__str__()

    def variant(self):
        return TypeTag.BOOL

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> BoolTag:
        return cls(deserializer.bool())

    def serialize(self, serializer: Serializer):
        serializer.bool(self.value)


class U8Tag(Deserializable, Serializable):
    value: int

    def __init__(self, value: int):
        self.value = value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, U8Tag):
            return NotImplemented
        return self.value == other.value

    def __str__(self):
        return self.value.__str__()

    def variant(self):
        return TypeTag.U8

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> U8Tag:
        return cls(deserializer.u8())

    def serialize(self, serializer: Serializer):
        serializer.u8(self.value)


class U16Tag(Deserializable, Serializable):
    value: int

    def __init__(self, value: int):
        self.value = value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, U16Tag):
            return NotImplemented
        return self.value == other.value

    def __str__(self):
        return self.value.__str__()

    def variant(self):
        return TypeTag.U16

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> U16Tag:
        return cls(deserializer.u16())

    def serialize(self, serializer: Serializer):
        serializer.u16(self.value)


class U32Tag(Deserializable, Serializable):
    value: int

    def __init__(self, value: int):
        self.value = value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, U32Tag):
            return NotImplemented
        return self.value == other.value

    def __str__(self):
        return self.value.__str__()

    def variant(self):
        return TypeTag.U32

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> U32Tag:
        return cls(deserializer.u32())

    def serialize(self, serializer: Serializer):
        serializer.u32(self.value)


class U64Tag(Deserializable, Serializable):
    value: int

    def __init__(self, value: int):
        self.value = value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, U64Tag):
            return NotImplemented
        return self.value == other.value

    def __str__(self):
        return self.value.__str__()

    def variant(self):
        return TypeTag.U64

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> U64Tag:
        return cls(deserializer.u64())

    def serialize(self, serializer: Serializer):
        serializer.u64(self.value)


class U128Tag(Deserializable, Serializable):
    value: int

    def __init__(self, value: int):
        self.value = value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, U128Tag):
            return NotImplemented
        return self.value == other.value

    def __str__(self):
        return self.value.__str__()

    def variant(self):
        return TypeTag.U128

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> U128Tag:
        return cls(deserializer.u128())

    def serialize(self, serializer: Serializer):
        serializer.u128(self.value)


class U256Tag(Deserializable, Serializable):
    value: int

    def __init__(self, value: int):
        self.value = value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, U256Tag):
            return NotImplemented
        return self.value == other.value

    def __str__(self):
        return self.value.__str__()

    def variant(self):
        return TypeTag.U256

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> U256Tag:
        return cls(deserializer.u256())

    def serialize(self, serializer: Serializer):
        serializer.u256(self.value)


class AccountAddressTag(Deserializable, Serializable):
    value: AccountAddress

    def __init__(self, value: AccountAddress):
        self.value = value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, AccountAddressTag):
            return NotImplemented
        return self.value == other.value

    def __str__(self):
        return self.value.__str__()

    def variant(self):
        return TypeTag.ACCOUNT_ADDRESS

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> AccountAddressTag:
        return cls(deserializer.struct(AccountAddress))

    def serialize(self, serializer: Serializer):
        serializer.struct(self.value)


class SignerTag(Deserializable, Serializable):
    def __eq__(self, other: object) -> bool:
        if not isinstance(other, SignerTag):
            return NotImplemented
        return True

    def __str__(self):
        return "signer"

    def variant(self):
        return TypeTag.SIGNER

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> SignerTag:
        return cls()

    def serialize(self, serializer: Serializer):
        pass


class VectorTag(Deserializable, Serializable):
    element_type: TypeTag

    def __init__(self, element_type: TypeTag):
        self.element_type = element_type

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, VectorTag):
            return NotImplemented
        return self.element_type == other.element_type

    def __str__(self):
        return f"vector<{self.element_type}>"

    def variant(self):
        return TypeTag.VECTOR

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> VectorTag:
        return cls(TypeTag.deserialize(deserializer))

    def serialize(self, serializer: Serializer):
        serializer.struct(self.element_type)


class StructTag(Deserializable, Serializable):
    address: AccountAddress
    module: str
    name: str
    type_args: List[TypeTag]

    def __init__(self, address, module, name, type_args):
        self.address = address
        self.module = module
        self.name = name
        self.type_args = type_args

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, StructTag):
            return NotImplemented
        return (
            self.address == other.address
            and self.module == other.module
            and self.name == other.name
            and self.type_args == other.type_args
        )

    def __str__(self) -> str:
        value = f"{self.address}::{self.module}::{self.name}"
        if len(self.type_args) > 0:
            value += f"<{self.type_args[0]}"
            for type_arg in self.type_args[1:]:
                value += f", {type_arg}"
            value += ">"
        return value

    @classmethod
    @lru_cache(maxsize=256)
    def from_str(cls, type_tag: str) -> StructTag:
        return cls._from_str_internal(type_tag, 0)[0][0].value

    @classmethod
    def _from_str_internal(cls, type_tag: str, index: int) -> Tuple[List[TypeTag], int]:
        name = ""
        tags = []
        inner_tags: List[TypeTag] = []

        while index < len(type_tag):
            letter = type_tag[index]
            index += 1

            if letter == " ":
                continue

            if letter == "<":
                inner_tags, index = cls._from_str_internal(type_tag, index)
            elif letter == ",":
                split = name.split("::")
                tag = TypeTag(
                    StructTag(
                        AccountAddress.from_str_relaxed(split[0]),
                        split[1],
                        split[2],
                        inner_tags,
                    )
                )
                tags.append(tag)
                name = ""
                inner_tags = []
            elif letter == ">":
                break
            else:
                name += letter

        split = name.split("::")
        tag = TypeTag(
            StructTag(
                AccountAddress.from_str_relaxed(split[0]),
                split[1],
                split[2],
                inner_tags,
            )
        )
        tags.append(tag)
        return (tags, index)

    def variant(self):
        return TypeTag.STRUCT

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> StructTag:
        address = deserializer.struct(AccountAddress)
        module = deserializer.str()
        name = deserializer.str()
        type_args = deserializer.sequence(TypeTag.deserialize)
        return cls(address, module, name, type_args)

    def serialize(self, serializer: Serializer):
        self.address.serialize(serializer)
        serializer.str(self.module)
        serializer.str(self.name)
        serializer.sequence(self.type_args, Serializer.struct)


class Test(unittest.TestCase):
    def test_primitive_type_tags_serialize_to_variant_index_only(self):
        # In BCS a primitive TypeTag is the variant index alone, with no
        # payload after it. The placeholder value must not leak into the
        # bytes, whatever it was constructed with.
        cases = [
            (TypeTag(BoolTag(True)), "00"),
            (TypeTag(U8Tag(5)), "01"),
            (TypeTag(U64Tag(7)), "02"),
            (TypeTag(U128Tag(7)), "03"),
            (
                TypeTag(AccountAddressTag(AccountAddress.from_str_relaxed("0x1"))),
                "04",
            ),
            (TypeTag(SignerTag()), "05"),
            (TypeTag(U16Tag(7)), "08"),
            (TypeTag(U32Tag(7)), "09"),
            (TypeTag(U256Tag(7)), "0a"),
        ]
        for tag, expected_hex in cases:
            serializer = Serializer()
            tag.serialize(serializer)
            self.assertEqual(serializer.output().hex(), expected_hex)
            # The node's encoding reads back as the same type.
            decoded = TypeTag.deserialize(Deserializer(bytes.fromhex(expected_hex)))
            self.assertEqual(decoded, tag)
            self.assertEqual(str(decoded), str(tag))

    def test_vector_type_tag_round_trip(self):
        tag = TypeTag(VectorTag(TypeTag(U8Tag(0))))
        serializer = Serializer()
        tag.serialize(serializer)
        self.assertEqual(serializer.output().hex(), "0601")
        decoded = TypeTag.deserialize(Deserializer(bytes.fromhex("0601")))
        self.assertEqual(decoded, tag)
        self.assertEqual(str(decoded), "vector<u8>")

        nested = TypeTag(VectorTag(TypeTag(VectorTag(TypeTag(U64Tag(0))))))
        serializer = Serializer()
        nested.serialize(serializer)
        self.assertEqual(serializer.output().hex(), "060602")
        self.assertEqual(TypeTag.deserialize(Deserializer(serializer.output())), nested)

    def test_struct_with_primitive_and_vector_type_args(self):
        tag = StructTag(
            AccountAddress.from_str_relaxed("0x1"),
            "coin",
            "Coin",
            [TypeTag(U8Tag(0)), TypeTag(VectorTag(TypeTag(BoolTag(False))))],
        )
        self.assertEqual(str(tag), "0x1::coin::Coin<u8, vector<bool>>")
        self.assertEqual(StructTag.from_bytes(tag.to_bytes()), tag)

    def test_nested_structs(self):
        l0 = "0x0::l0::L0"
        l10 = "0x1::l10::L10"
        l20 = "0x2::l20::L20"
        l11 = "0x1::l11::L11"
        composite = f"{l0}<{l10}<{l20}>, {l11}>"
        derived = StructTag.from_str(composite)
        self.assertEqual(composite, f"{derived}")
        in_bytes = derived.to_bytes()
        from_bytes = StructTag.from_bytes(in_bytes)
        self.assertEqual(derived, from_bytes)


if __name__ == "__main__":
    unittest.main()
