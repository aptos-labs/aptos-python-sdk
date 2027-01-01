# Copyright © Aptos Foundation
# SPDX-License-Identifier: Apache-2.0

from __future__ import annotations

import re
import typing
import unittest
from functools import lru_cache
from typing import Callable, Dict, List, Tuple

from .account_address import AccountAddress
from .bcs import Deserializable, Deserializer, Serializable, Serializer
from .errors import AptosSDKError, InvalidTypeTagError

# A Move identifier: a letter, or an underscore followed by at least one more character.
_IDENTIFIER = re.compile(r"(?:[A-Za-z][A-Za-z0-9_]*|_[A-Za-z0-9_]+)")


class TypeTag(Deserializable, Serializable):
    """TypeTag represents a type in Move.

    Only vectors and structs have content. The value held by a primitive tag, such as
    ``U64Tag(0)``, is a placeholder: it is neither encoded nor compared.
    """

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
    # 11 is the function type tag, which this SDK does not support.
    I8: int = 12
    I16: int = 13
    I32: int = 14
    I64: int = 15
    I128: int = 16
    I256: int = 17

    value: typing.Any

    def __init__(self, value: typing.Any):
        self.value = value

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, TypeTag):
            return NotImplemented
        if self.value.variant() != other.value.variant():
            return False
        return self.value.variant() in _PRIMITIVE_NAMES or self.value == other.value

    def __str__(self):
        return _PRIMITIVE_NAMES.get(self.value.variant()) or str(self.value)

    def __repr__(self):
        return self.__str__()

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> TypeTag:
        variant = deserializer.uleb128()
        if variant == TypeTag.VECTOR:
            return cls(VectorTag.deserialize(deserializer))
        if variant == TypeTag.STRUCT:
            return cls(StructTag.deserialize(deserializer))
        name = _PRIMITIVE_NAMES.get(variant)
        if name is None:
            raise InvalidTypeTagError(f"Unknown TypeTag variant: {variant}")
        return cls(_PRIMITIVES[name]())

    def serialize(self, serializer: Serializer):
        serializer.uleb128(self.value.variant())
        if self.value.variant() not in _PRIMITIVE_NAMES:
            serializer.struct(self.value)

    @classmethod
    def from_str(cls, type_tag: str) -> TypeTag:
        """Parse a Move type such as ``u64``, ``vector<u8>`` or ``0x1::coin::Coin<...>``.

        Raises :class:`~aptos_sdk.errors.InvalidTypeTagError` on malformed input.
        """
        tag, index = _parse_type_tag(type_tag, 0)
        if index != len(type_tag):
            raise InvalidTypeTagError(
                f"Unexpected {type_tag[index]!r} at position {index} in type tag {type_tag!r}"
            )
        return tag


class BoolTag(Deserializable, Serializable):
    value: bool

    def __init__(self, value: bool = False):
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

    def __init__(self, value: int = 0):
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

    def __init__(self, value: int = 0):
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

    def __init__(self, value: int = 0):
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

    def __init__(self, value: int = 0):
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

    def __init__(self, value: int = 0):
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

    def __init__(self, value: int = 0):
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

    def __init__(self, value: AccountAddress = AccountAddress(bytes(32))):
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


class _UnitTag(Deserializable, Serializable):
    """Base of the primitive tags that hold no placeholder value."""

    VARIANT: int

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, _UnitTag):
            return NotImplemented
        return self.VARIANT == other.VARIANT

    def __str__(self):
        return _PRIMITIVE_NAMES[self.VARIANT]

    def variant(self):
        return self.VARIANT

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> _UnitTag:
        return cls()

    def serialize(self, serializer: Serializer):
        pass


class SignerTag(_UnitTag):
    VARIANT = TypeTag.SIGNER


class I8Tag(_UnitTag):
    VARIANT = TypeTag.I8


class I16Tag(_UnitTag):
    VARIANT = TypeTag.I16


class I32Tag(_UnitTag):
    VARIANT = TypeTag.I32


class I64Tag(_UnitTag):
    VARIANT = TypeTag.I64


class I128Tag(_UnitTag):
    VARIANT = TypeTag.I128


class I256Tag(_UnitTag):
    VARIANT = TypeTag.I256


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
        """Parse ``address::module::name<...>``.

        Raises :class:`~aptos_sdk.errors.InvalidTypeTagError` on malformed input or a type that
        is not a struct.
        """
        tag = TypeTag.from_str(type_tag).value
        if not isinstance(tag, StructTag):
            raise InvalidTypeTagError(f"Invalid struct tag: {type_tag!r} is not a struct")
        return tag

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


_PRIMITIVES: Dict[str, Callable[[], typing.Any]] = {
    "bool": BoolTag,
    "u8": U8Tag,
    "u16": U16Tag,
    "u32": U32Tag,
    "u64": U64Tag,
    "u128": U128Tag,
    "u256": U256Tag,
    "address": AccountAddressTag,
    "signer": SignerTag,
    "i8": I8Tag,
    "i16": I16Tag,
    "i32": I32Tag,
    "i64": I64Tag,
    "i128": I128Tag,
    "i256": I256Tag,
}
_PRIMITIVE_NAMES: Dict[int, str] = {tag().variant(): name for name, tag in _PRIMITIVES.items()}


def _skip_whitespace(type_tag: str, index: int) -> int:
    while index < len(type_tag) and type_tag[index].isspace():
        index += 1
    return index


def _parse_type_tag(type_tag: str, index: int) -> Tuple[TypeTag, int]:
    """Parse one tag at ``index``; return it and the index of the next non-space character.

    Whitespace is allowed around a tag and its generic arguments, never inside a name.
    """
    start = index = _skip_whitespace(type_tag, index)
    while index < len(type_tag) and type_tag[index] not in "<>," and not type_tag[index].isspace():
        index += 1
    name = type_tag[start:index]
    index = _skip_whitespace(type_tag, index)

    type_args: List[TypeTag] = []
    if index < len(type_tag) and type_tag[index] == "<":
        while True:
            type_arg, index = _parse_type_tag(type_tag, index + 1)
            type_args.append(type_arg)
            if index == len(type_tag):
                raise InvalidTypeTagError(f"Missing '>' in type tag {type_tag!r}")
            if type_tag[index] == ">":
                break
            if type_tag[index] != ",":
                raise InvalidTypeTagError(
                    f"Unexpected {type_tag[index]!r} at position {index} in type tag {type_tag!r}"
                )
        index = _skip_whitespace(type_tag, index + 1)
        if index < len(type_tag) and type_tag[index] == "<":
            raise InvalidTypeTagError(
                f"Unexpected '<' in type tag: a token may have at most one "
                f"generic argument list, got {type_tag!r}"
            )
    return _make_tag(name, type_args), index


def _make_tag(name: str, type_args: List[TypeTag]) -> TypeTag:
    if name == "vector":
        if len(type_args) != 1:
            raise InvalidTypeTagError(
                f"vector<...> expects exactly one type argument, got {len(type_args)}"
            )
        return TypeTag(VectorTag(type_args[0]))
    if name in _PRIMITIVES:
        if type_args:
            raise InvalidTypeTagError(f"Primitive type {name!r} does not take type arguments")
        return TypeTag(_PRIMITIVES[name]())

    parts = name.split("::")
    if len(parts) != 3 or not all(_IDENTIFIER.fullmatch(part) for part in parts[1:]):
        raise InvalidTypeTagError(f"Invalid struct tag format: {name!r}")
    try:
        address = AccountAddress.from_str_relaxed(parts[0])
    except (AptosSDKError, RuntimeError, ValueError) as exc:
        raise InvalidTypeTagError(f"Invalid address in type tag {name!r}: {exc}") from exc
    return TypeTag(StructTag(address, parts[1], parts[2], type_args))


class Test(unittest.TestCase):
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

    def test_bcs_encoding(self):
        """Primitives are only their index: a payload would shift the rest of a transaction."""
        for text, encoded in {
            "bool": "00",
            "u8": "01",
            "u64": "02",
            "u128": "03",
            "address": "04",
            "signer": "05",
            "vector<u8>": "0601",
            "u16": "08",
            "u32": "09",
            "u256": "0a",
            "i8": "0c",
            "i16": "0d",
            "i32": "0e",
            "i64": "0f",
            "i128": "10",
            "i256": "11",
            "vector<vector<i8>>": "06060c",
            "0x1::a::B<u64>": "07" + "00" * 31 + "01" + "0161" + "0142" + "0102",
        }.items():
            tag = TypeTag.from_str(text)
            self.assertEqual(tag.to_bytes().hex(), encoded)
            self.assertEqual(TypeTag.from_bytes(bytes.fromhex(encoded)), tag)
            self.assertEqual(str(tag), text)
        self.assertEqual(TypeTag(U64Tag(5)).to_bytes(), b"\x02")
        self.assertEqual(TypeTag(U64Tag(5)), TypeTag.from_str("u64"))

    def test_unknown_variant(self):
        for variant in (11, 18):
            with self.assertRaises(InvalidTypeTagError):
                TypeTag.from_bytes(bytes([variant]))

    def test_malformed_strings_rejected(self):
        for text in (
            "",
            "vector",
            "vector<u8",
            "vector<u8>>",
            "vector<>",
            "vector<u8,>",
            "vector<u8, u8>",
            "vec tor<u8>",
            "u8 u8",
            "u8<u8>",
            "<u8>",
            "0x1::a",
            "0x1::a::B C",
            "0x1::a::b-c",
            "0x1::a::1B",
            "0x1::a::_",
            "0x1::a::B::C",
            "0x1::a::B<u8>C",
            "0x1::a::B<u8><u8>",
            "0x1::a::B, 0x1::c::D",
            "0xzz::a::B",
        ):
            with self.subTest(text):
                with self.assertRaises(InvalidTypeTagError):
                    TypeTag.from_str(text)
                with self.assertRaises(InvalidTypeTagError):
                    StructTag.from_str(text)
        with self.assertRaises(InvalidTypeTagError):
            StructTag.from_str("u8")

    def test_whitespace_around_arguments(self):
        self.assertEqual(
            str(StructTag.from_str(" 0x1::a::B < u8 ,\tvector< u16 > > ")),
            "0x1::a::B<u8, vector<u16>>",
        )


if __name__ == "__main__":
    unittest.main()
