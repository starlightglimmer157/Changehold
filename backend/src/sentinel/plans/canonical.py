"""Immutable JSON values and RFC 8785 canonical serialization.

Plans use a deliberately small JSON subset:

- strings (valid Unicode, so no lone surrogates);
- integers within ±(2**53 - 1), the range every JSON implementation represents exactly (I-JSON,
  RFC 7493);
- booleans, null, arrays and objects with string keys.

Floats are rejected. ``1`` and ``1.0`` would be different values to some readers and equal to
others. Decimal quantities must be strings.

Canonical bytes come from ``rfc8785.dumps`` (Trail of Bits' implementation of the JSON
Canonicalization Scheme), never from ``json.dumps(sort_keys=True)``. JCS orders keys by UTF-16
code units, serializes strings and numbers in one exact form and emits UTF-8.
"""

import hashlib
from collections.abc import Iterator, Mapping
from types import MappingProxyType
from typing import Annotated, Any

import rfc8785
from pydantic import BeforeValidator, GetCoreSchemaHandler, PlainSerializer
from pydantic_core import core_schema

from sentinel.plans.errors import CanonicalizationError

MAX_SAFE_INTEGER = 2**53 - 1

# str | int | bool | None | tuple[FrozenJson, ...] | FrozenJsonObject. Use ``JsonValue`` for
# model fields: it validates, freezes and serializes.
FrozenJson = Any


class FrozenJsonObject(Mapping[str, FrozenJson]):
    """A deeply immutable JSON object. Nested objects and arrays are frozen too."""

    __slots__ = ("_items",)

    def __init__(self, data: Mapping[str, Any]) -> None:
        items: dict[str, FrozenJson] = {}
        for key, value in data.items():
            if not isinstance(key, str):
                raise CanonicalizationError("object keys must be strings")
            _check_string(key)
            items[key] = freeze_json(value)
        self._items: Mapping[str, FrozenJson] = MappingProxyType(items)

    def __getitem__(self, key: str) -> FrozenJson:
        return self._items[key]

    def __iter__(self) -> Iterator[str]:
        return iter(self._items)

    def __len__(self) -> int:
        return len(self._items)

    def __hash__(self) -> int:
        return hash(tuple(sorted(self._items.items())))

    def __repr__(self) -> str:
        return f"FrozenJsonObject({dict(self._items)!r})"

    @classmethod
    def __get_pydantic_core_schema__(
        cls, source: Any, handler: GetCoreSchemaHandler
    ) -> core_schema.CoreSchema:
        return core_schema.no_info_plain_validator_function(
            _validate_object,
            serialization=core_schema.plain_serializer_function_ser_schema(thaw_json),
        )


def _validate_object(value: Any) -> FrozenJsonObject:
    if isinstance(value, FrozenJsonObject):
        return value
    if not isinstance(value, Mapping):
        raise ValueError("must be a JSON object")
    try:
        return FrozenJsonObject(value)
    except CanonicalizationError as error:
        raise ValueError(str(error)) from None


def freeze_json(value: Any) -> FrozenJson:
    """Convert to the immutable JSON subset, or raise ``CanonicalizationError``."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, str):
        _check_string(value)
        return value
    if isinstance(value, int):
        if not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            raise CanonicalizationError("integers must be within ±(2**53 - 1)")
        return int(value)  # drops int subclasses such as IntEnum
    if isinstance(value, float):
        raise CanonicalizationError("floats are not allowed; use integers or strings")
    if isinstance(value, Mapping):
        return value if isinstance(value, FrozenJsonObject) else FrozenJsonObject(value)
    if isinstance(value, list | tuple):
        return tuple(freeze_json(item) for item in value)
    raise CanonicalizationError(f"unsupported JSON value of type {type(value).__name__}")


def thaw_json(value: FrozenJson) -> Any:
    """Plain ``dict``/``list`` form, for serialization."""
    if isinstance(value, Mapping):
        return {key: thaw_json(item) for key, item in value.items()}
    if isinstance(value, tuple | list):
        return [thaw_json(item) for item in value]
    return value


def _check_string(value: str) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise CanonicalizationError("strings must be valid Unicode (no lone surrogates)") from None


def _freeze_for_validation(value: Any) -> FrozenJson:
    try:
        return freeze_json(value)
    except CanonicalizationError as error:
        raise ValueError(str(error)) from None


JsonValue = Annotated[
    Any,
    BeforeValidator(_freeze_for_validation),
    PlainSerializer(thaw_json),
]


def canonical_json(value: Any) -> bytes:
    """RFC 8785 canonical UTF-8 bytes of ``value``, restricted to the plan JSON subset."""
    plain = thaw_json(freeze_json(value))  # validates every value first
    try:
        return rfc8785.dumps(plain)
    except (rfc8785.CanonicalizationError, UnicodeError) as error:
        # Defence in depth: freeze_json should already have rejected anything that fails here.
        raise CanonicalizationError(f"cannot canonicalize: {type(error).__name__}") from None


def sha256_hex(data: bytes) -> str:
    """Lowercase hexadecimal SHA-256, 64 characters."""
    return hashlib.sha256(data).hexdigest()
