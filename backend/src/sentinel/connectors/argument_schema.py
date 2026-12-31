"""Registration-time check that an argument model is strict and closed at every depth.

``model_config`` on the outer class says nothing about nested models or per-field overrides, so
this walks Pydantic's compiled core schema, which describes exactly how input will be validated.
It is an allowlist: a node or setting that is not listed here is rejected, including any a future
Pydantic version introduces.

Besides strictness, the arguments stored in a plan must be exactly what the connector receives
and must validate again later (B5). Aliases, excluded or computed fields and custom serializers
break that, so they are rejected too.
"""

from collections.abc import Iterator
from typing import Any

from pydantic import BaseModel

_SCALARS = frozenset({"str", "int", "bool", "none", "literal"})
# Strict mode still applies these, silently rewriting what the agent sent.
_STRING_REWRITES = ("strip_whitespace", "to_lower", "to_upper")
# Field settings that make the stored arguments differ from what was validated.
_FORBIDDEN_FIELD_KEYS = (
    "validation_alias",
    "serialization_alias",
    "serialization_exclude",
    "serialization_exclude_if",
)


def argument_schema_problems(model: type[BaseModel]) -> list[str]:
    """Reasons ``model`` may not be used for tool arguments. Empty means it may."""
    if not model.__pydantic_complete__:
        model.model_rebuild(raise_errors=False)
    if not model.__pydantic_complete__:
        return [f"{model.__name__}: the model has unresolved type references"]
    return sorted(set(_problems(model.__pydantic_core_schema__, model.__name__)))


def _problems(node: Any, where: str) -> Iterator[str]:
    kind = node.get("type")
    if node.get("strict") is False:
        yield f"{where}: strict validation is switched off"
    if "serialization" in node:
        yield f"{where}: custom serialization is not allowed"
    for rewrite in _STRING_REWRITES:
        if node.get(rewrite):
            yield f"{where}: {rewrite} would change the value"

    if kind in _SCALARS:
        return
    if kind == "definitions":
        yield from _problems(node["schema"], where)
        for definition in node["definitions"]:
            yield from _problems(definition, where)
    elif kind == "definition-ref":
        return  # the referenced schema is in "definitions" and checked there
    elif kind == "model":
        yield from _model_problems(node, where)
    elif kind in ("nullable", "default", "function-after"):
        yield from _problems(node["schema"], where)
    elif kind in ("list", "tuple"):
        items = node.get("items_schema")
        if items is None:
            yield f"{where}: list items need a declared type"
            return
        for item in items if isinstance(items, list) else [items]:
            yield from _problems(item, f"{where}[]")
    elif kind == "dict":
        if node.get("keys_schema", {}).get("type") != "str":
            yield f"{where}: object keys must be str"
        values = node.get("values_schema")
        if values is None:
            yield f"{where}: object values need a declared type"
            return
        yield from _problems(values, f"{where}{{}}")
    elif kind == "union":
        for choice in node["choices"]:
            yield from _problems(choice[0] if isinstance(choice, tuple) else choice, where)
    elif kind == "tagged-union":
        for choice in node["choices"].values():
            yield from _problems(choice, where)
    elif kind in ("function-before", "function-wrap", "function-plain"):
        yield f"{where}: before, wrap and plain validators can bypass strict validation"
    else:
        yield f"{where}: type {kind!r} is not supported in tool arguments"


def _model_problems(node: Any, where: str) -> Iterator[str]:
    cls = node["cls"]
    name = cls.__name__
    if node.get("root_model"):
        yield f"{where}: root models are not supported"
        return
    if cls.model_config.get("strict") is not True:
        yield f"{where}: model {name} must set strict=True"
    if cls.model_config.get("extra") != "forbid":
        yield f'{where}: model {name} must set extra="forbid"'
    for rewrite in _STRING_REWRITES:
        if cls.model_config.get(f"str_{rewrite}"):
            yield f"{where}: model {name} sets str_{rewrite}, which would change values"

    schema = node["schema"]
    if schema.get("type") in ("function-before", "function-wrap", "function-plain"):
        yield f"{where}: model {name} has a before, wrap or plain model validator"
        return
    while schema.get("type") == "function-after":
        schema = schema["schema"]
    if schema.get("type") != "model-fields":
        yield f"{where}: model {name} has an unsupported structure"
        return
    if schema.get("computed_fields"):
        yield f"{where}: model {name} must not have computed fields"
    for field_name, field in schema["fields"].items():
        path = f"{where}.{field_name}"
        for key in _FORBIDDEN_FIELD_KEYS:
            if key in field:
                yield f"{path}: {key.replace('_', ' ')} is not allowed"
        yield from _problems(field["schema"], path)
