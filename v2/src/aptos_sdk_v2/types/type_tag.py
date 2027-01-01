"""Move type system tags — TypeTag, StructTag, and primitive type tags."""

from __future__ import annotations

import re
from dataclasses import dataclass

from ..bcs import Deserializer, Serializer
from ..errors import InvalidAddressError, InvalidTypeTagError
from .account_address import AccountAddress

# A Move identifier: a letter, or an underscore followed by at least one more character.
_IDENTIFIER = re.compile(r"(?:[A-Za-z][A-Za-z0-9_]*|_[A-Za-z0-9_]+)")


class TypeTagVariant:
    BOOL = 0
    U8 = 1
    U64 = 2
    U128 = 3
    ACCOUNT_ADDRESS = 4
    SIGNER = 5
    VECTOR = 6
    STRUCT = 7
    U16 = 8
    U32 = 9
    U256 = 10
    # 11 is the function type tag, which this SDK does not support.
    I8 = 12
    I16 = 13
    I32 = 14
    I64 = 15
    I128 = 16
    I256 = 17


# Maps variant discriminant → canonical type-name string used by TypeTag.__str__.
# Only primitive variants appear here; VectorTag and StructTag have their own __str__.
_PRIMITIVE_TYPE_NAMES: dict[int, str] = {
    TypeTagVariant.BOOL: "bool",
    TypeTagVariant.U8: "u8",
    TypeTagVariant.U16: "u16",
    TypeTagVariant.U32: "u32",
    TypeTagVariant.U64: "u64",
    TypeTagVariant.U128: "u128",
    TypeTagVariant.U256: "u256",
    TypeTagVariant.ACCOUNT_ADDRESS: "address",
    TypeTagVariant.SIGNER: "signer",
    TypeTagVariant.I8: "i8",
    TypeTagVariant.I16: "i16",
    TypeTagVariant.I32: "i32",
    TypeTagVariant.I64: "i64",
    TypeTagVariant.I128: "i128",
    TypeTagVariant.I256: "i256",
}


# --- Primitive tag classes ---


@dataclass(frozen=True, slots=True)
class BoolTag:
    value: bool

    def variant(self) -> int:
        return TypeTagVariant.BOOL

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> BoolTag:
        return cls(deserializer.bool())

    def serialize(self, serializer: Serializer) -> None:
        serializer.bool(self.value)


@dataclass(frozen=True, slots=True)
class U8Tag:
    value: int

    def variant(self) -> int:
        return TypeTagVariant.U8

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> U8Tag:
        return cls(deserializer.u8())

    def serialize(self, serializer: Serializer) -> None:
        serializer.u8(self.value)


@dataclass(frozen=True, slots=True)
class U16Tag:
    value: int

    def variant(self) -> int:
        return TypeTagVariant.U16

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> U16Tag:
        return cls(deserializer.u16())

    def serialize(self, serializer: Serializer) -> None:
        serializer.u16(self.value)


@dataclass(frozen=True, slots=True)
class U32Tag:
    value: int

    def variant(self) -> int:
        return TypeTagVariant.U32

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> U32Tag:
        return cls(deserializer.u32())

    def serialize(self, serializer: Serializer) -> None:
        serializer.u32(self.value)


@dataclass(frozen=True, slots=True)
class U64Tag:
    value: int

    def variant(self) -> int:
        return TypeTagVariant.U64

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> U64Tag:
        return cls(deserializer.u64())

    def serialize(self, serializer: Serializer) -> None:
        serializer.u64(self.value)


@dataclass(frozen=True, slots=True)
class U128Tag:
    value: int

    def variant(self) -> int:
        return TypeTagVariant.U128

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> U128Tag:
        return cls(deserializer.u128())

    def serialize(self, serializer: Serializer) -> None:
        serializer.u128(self.value)


@dataclass(frozen=True, slots=True)
class U256Tag:
    value: int

    def variant(self) -> int:
        return TypeTagVariant.U256

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> U256Tag:
        return cls(deserializer.u256())

    def serialize(self, serializer: Serializer) -> None:
        serializer.u256(self.value)


@dataclass(frozen=True, slots=True)
class AccountAddressTag:
    value: AccountAddress

    def variant(self) -> int:
        return TypeTagVariant.ACCOUNT_ADDRESS

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> AccountAddressTag:
        return cls(deserializer.struct(AccountAddress))

    def serialize(self, serializer: Serializer) -> None:
        serializer.struct(self.value)


@dataclass(frozen=True, slots=True)
class SignerTag:
    def variant(self) -> int:
        return TypeTagVariant.SIGNER

    def __str__(self) -> str:
        return "signer"

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> SignerTag:
        return cls()

    def serialize(self, serializer: Serializer) -> None:
        pass


@dataclass(frozen=True, slots=True)
class I8Tag:
    value: int = 0

    def variant(self) -> int:
        return TypeTagVariant.I8

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> I8Tag:
        return cls(deserializer.i8())

    def serialize(self, serializer: Serializer) -> None:
        serializer.i8(self.value)


@dataclass(frozen=True, slots=True)
class I16Tag:
    value: int = 0

    def variant(self) -> int:
        return TypeTagVariant.I16

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> I16Tag:
        return cls(deserializer.i16())

    def serialize(self, serializer: Serializer) -> None:
        serializer.i16(self.value)


@dataclass(frozen=True, slots=True)
class I32Tag:
    value: int = 0

    def variant(self) -> int:
        return TypeTagVariant.I32

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> I32Tag:
        return cls(deserializer.i32())

    def serialize(self, serializer: Serializer) -> None:
        serializer.i32(self.value)


@dataclass(frozen=True, slots=True)
class I64Tag:
    value: int = 0

    def variant(self) -> int:
        return TypeTagVariant.I64

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> I64Tag:
        return cls(deserializer.i64())

    def serialize(self, serializer: Serializer) -> None:
        serializer.i64(self.value)


@dataclass(frozen=True, slots=True)
class I128Tag:
    value: int = 0

    def variant(self) -> int:
        return TypeTagVariant.I128

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> I128Tag:
        return cls(deserializer.i128())

    def serialize(self, serializer: Serializer) -> None:
        serializer.i128(self.value)


@dataclass(frozen=True, slots=True)
class I256Tag:
    value: int = 0

    def variant(self) -> int:
        return TypeTagVariant.I256

    def __str__(self) -> str:
        return str(self.value)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> I256Tag:
        return cls(deserializer.i256())

    def serialize(self, serializer: Serializer) -> None:
        serializer.i256(self.value)


# --- StructTag ---


@dataclass(slots=True)
class StructTag:
    address: AccountAddress
    module: str
    name: str
    type_args: list[TypeTag]

    def variant(self) -> int:
        return TypeTagVariant.STRUCT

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
        if self.type_args:
            args = ", ".join(str(a) for a in self.type_args)
            value += f"<{args}>"
        return value

    @classmethod
    def from_str(cls, type_tag: str) -> StructTag:
        """Parse ``address::module::name<...>``.

        Raises :class:`InvalidTypeTagError` on malformed input or a non-struct type.
        """
        inner = TypeTag.from_str(type_tag).value
        if not isinstance(inner, StructTag):
            raise InvalidTypeTagError(f"Invalid struct tag format: {type_tag!r} is not a struct")
        return inner

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> StructTag:
        address = deserializer.struct(AccountAddress)
        module = deserializer.str()
        name = deserializer.str()
        type_args = deserializer.sequence(TypeTag.deserialize)
        return cls(address, module, name, type_args)

    def serialize(self, serializer: Serializer) -> None:
        self.address.serialize(serializer)
        serializer.str(self.module)
        serializer.str(self.name)
        serializer.sequence(self.type_args, Serializer.struct)


# --- TypeTag (wrapper) ---


@dataclass(slots=True)
class VectorTag:
    element_type: TypeTag

    def variant(self) -> int:
        return TypeTagVariant.VECTOR

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, VectorTag):
            return NotImplemented
        return self.element_type == other.element_type

    def __str__(self) -> str:
        return f"vector<{self.element_type}>"

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> VectorTag:
        return cls(TypeTag.deserialize(deserializer))

    def serialize(self, serializer: Serializer) -> None:
        serializer.struct(self.element_type)


@dataclass(slots=True)
class TypeTag:
    value: (
        BoolTag
        | U8Tag
        | U16Tag
        | U32Tag
        | U64Tag
        | U128Tag
        | U256Tag
        | AccountAddressTag
        | SignerTag
        | I8Tag
        | I16Tag
        | I32Tag
        | I64Tag
        | I128Tag
        | I256Tag
        | VectorTag
        | StructTag
    )

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, TypeTag):
            return NotImplemented
        v1, v2 = self.value.variant(), other.value.variant()
        if v1 != v2:
            return False
        # Primitive variants carry no BCS payload; two TypeTags with the same primitive
        # variant represent the same Move type regardless of any placeholder value.
        if v1 in _PRIMITIVE_TYPE_NAMES:
            return True
        return self.value == other.value

    def __str__(self) -> str:
        # Primitive variants render as their Move type name (e.g. "u64"), not their
        # placeholder value; VectorTag and StructTag provide their own __str__.
        name = _PRIMITIVE_TYPE_NAMES.get(self.value.variant())
        return name if name is not None else str(self.value)

    def __repr__(self) -> str:
        return str(self)

    @classmethod
    def deserialize(cls, deserializer: Deserializer) -> TypeTag:
        variant = deserializer.uleb128()
        match variant:
            # Primitive variants carry no BCS payload after the discriminant.
            case TypeTagVariant.BOOL:
                return cls(BoolTag(False))
            case TypeTagVariant.U8:
                return cls(U8Tag(0))
            case TypeTagVariant.U16:
                return cls(U16Tag(0))
            case TypeTagVariant.U32:
                return cls(U32Tag(0))
            case TypeTagVariant.U64:
                return cls(U64Tag(0))
            case TypeTagVariant.U128:
                return cls(U128Tag(0))
            case TypeTagVariant.U256:
                return cls(U256Tag(0))
            case TypeTagVariant.ACCOUNT_ADDRESS:
                return cls(AccountAddressTag(AccountAddress(b"\x00" * 32)))
            case TypeTagVariant.SIGNER:
                return cls(SignerTag())
            case TypeTagVariant.I8:
                return cls(I8Tag())
            case TypeTagVariant.I16:
                return cls(I16Tag())
            case TypeTagVariant.I32:
                return cls(I32Tag())
            case TypeTagVariant.I64:
                return cls(I64Tag())
            case TypeTagVariant.I128:
                return cls(I128Tag())
            case TypeTagVariant.I256:
                return cls(I256Tag())
            # Composite variants do have inner BCS data.
            case TypeTagVariant.VECTOR:
                return cls(VectorTag.deserialize(deserializer))
            case TypeTagVariant.STRUCT:
                return cls(StructTag.deserialize(deserializer))
            case _:
                raise InvalidTypeTagError(f"Unknown TypeTag variant: {variant}")

    def serialize(self, serializer: Serializer) -> None:
        serializer.uleb128(self.value.variant())
        # Primitive variants (bool, u8 … u256, address, signer) are pure discriminants
        # in the Aptos BCS TypeTag encoding — no payload follows the variant byte.
        if isinstance(self.value, (VectorTag, StructTag)):
            serializer.struct(self.value)

    @classmethod
    def from_str(cls, type_tag: str) -> TypeTag:
        """Parse a Move type-tag string into a :class:`TypeTag`.

        Supports:
            * primitives: ``bool``, ``u8`` … ``u256``, ``i8`` … ``i256``, ``address``, ``signer``
            * vectors: ``vector<inner>``
            * structs: ``addr::module::name<...>``

        Raises :class:`InvalidTypeTagError` on malformed input.
        """
        tag, index = _parse_type_tag(type_tag, 0)
        if index != len(type_tag):
            if type_tag[index] == ",":
                raise InvalidTypeTagError(f"Expected exactly one type tag, got {type_tag!r}")
            raise InvalidTypeTagError(
                f"Unexpected {type_tag[index]!r} at position {index} in type tag {type_tag!r}"
            )
        return tag


# --- Parser for string representation ---


def _primitive_tag(name: str) -> TypeTag | None:
    """Return a fresh primitive ``TypeTag`` for ``name``, or ``None`` if not primitive.

    A new instance is returned each call so that callers cannot accidentally
    mutate a shared singleton (TypeTag is not frozen).
    """
    match name:
        case "bool":
            return TypeTag(BoolTag(False))
        case "u8":
            return TypeTag(U8Tag(0))
        case "u16":
            return TypeTag(U16Tag(0))
        case "u32":
            return TypeTag(U32Tag(0))
        case "u64":
            return TypeTag(U64Tag(0))
        case "u128":
            return TypeTag(U128Tag(0))
        case "u256":
            return TypeTag(U256Tag(0))
        case "address":
            return TypeTag(AccountAddressTag(AccountAddress(b"\x00" * 32)))
        case "signer":
            return TypeTag(SignerTag())
        case "i8":
            return TypeTag(I8Tag())
        case "i16":
            return TypeTag(I16Tag())
        case "i32":
            return TypeTag(I32Tag())
        case "i64":
            return TypeTag(I64Tag())
        case "i128":
            return TypeTag(I128Tag())
        case "i256":
            return TypeTag(I256Tag())
        case _:
            return None


def _skip_whitespace(type_tag: str, index: int) -> int:
    while index < len(type_tag) and type_tag[index].isspace():
        index += 1
    return index


def _parse_type_tag(type_tag: str, index: int) -> tuple[TypeTag, int]:
    """Parse one tag at ``index``; return it and the index of the next non-space character.

    Whitespace is allowed around a tag and its generic arguments, never inside a name.
    """
    start = index = _skip_whitespace(type_tag, index)
    while index < len(type_tag) and type_tag[index] not in "<>," and not type_tag[index].isspace():
        index += 1
    name = type_tag[start:index]
    index = _skip_whitespace(type_tag, index)

    type_args: list[TypeTag] = []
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


def _make_tag(name: str, inner_tags: list[TypeTag]) -> TypeTag:
    """Resolve a parsed token into a primitive, vector, or struct tag."""
    if name == "vector":
        if len(inner_tags) != 1:
            raise InvalidTypeTagError(
                f"vector<...> expects exactly one type argument, got {len(inner_tags)}"
            )
        return TypeTag(VectorTag(inner_tags[0]))
    primitive = _primitive_tag(name)
    if primitive is not None:
        if inner_tags:
            raise InvalidTypeTagError(f"Primitive type {name!r} does not take type arguments")
        return primitive
    return _make_struct_tag(name, inner_tags)


def _make_struct_tag(name: str, inner_tags: list[TypeTag]) -> TypeTag:
    parts = name.split("::")
    if len(parts) != 3 or not all(_IDENTIFIER.fullmatch(part) for part in parts[1:]):
        raise InvalidTypeTagError(f"Invalid struct tag format: {name!r}")
    try:
        address = AccountAddress.from_str_relaxed(parts[0])
    except InvalidAddressError as exc:
        raise InvalidTypeTagError(f"Invalid address in type tag {name!r}: {exc}") from exc
    return TypeTag(
        StructTag(
            address,
            parts[1],
            parts[2],
            inner_tags,
        )
    )
