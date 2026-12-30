"""RFC 8785 canonicalization: test vectors from the RFC, plus the plan JSON subset's rules."""

import json
from types import MappingProxyType

import pytest

from sentinel.plans.canonical import (
    MAX_SAFE_INTEGER,
    FrozenJsonObject,
    canonical_json,
    freeze_json,
    sha256_hex,
)
from sentinel.plans.errors import CanonicalizationError

# --- RFC 8785 test vectors --------------------------------------------------------------------


def test_rfc8785_section_3_2_3_sorting_vector() -> None:
    """Keys sort by UTF-16 code units: the emoji (a surrogate pair, 0xD83D...) sorts before
    U+FB33, although by code point it is larger."""
    data = {
        "\u20ac": "Euro Sign",
        "\r": "Carriage Return",
        "\ufb33": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "\U0001f600": "Emoji: Grinning Face",
        "\u0080": "Control",
        "\u00f6": "Latin Small Letter O With Diaeresis",
    }
    values = list(json.loads(canonical_json(data)).values())
    assert values == [
        "Carriage Return",
        "One",
        "Control",
        "Latin Small Letter O With Diaeresis",
        "Euro Sign",
        "Emoji: Grinning Face",
        "Hebrew Letter Dalet With Dagesh",
    ]


def test_rfc8785_section_3_2_4_string_and_literal_bytes() -> None:
    """The RFC's sample, without its float array (floats are outside the plan subset).
    Expected bytes follow §3.2.2.2: only \\b \\t \\n \\f \\r get short escapes, other
    controls become lowercase \\u00hh, and non-ASCII is emitted as UTF-8, unescaped."""
    data = {"string": '\u20ac$\u000f\nA\'B"\\\\"/', "literals": [None, True, False]}
    expected = (
        b'{"literals":[null,true,false],"string":"'
        + "\u20ac".encode()
        + b'$\\u000f\\nA\'B\\"\\\\\\\\\\"/"}'
    )
    assert canonical_json(data) == expected


def test_rfc8785_integers_from_appendix_b() -> None:
    assert canonical_json([0, -0, 9007199254740991, -9007199254740991]) == (
        b"[0,0,9007199254740991,-9007199254740991]"
    )


def test_no_insignificant_whitespace_and_utf8_output() -> None:
    assert canonical_json({"b": [1, {"d": "é", "c": None}], "a": True}) == (
        b'{"a":true,"b":[1,{"c":null,"d":"\xc3\xa9"}]}'
    )


def test_array_order_is_preserved_and_nested_keys_sorted() -> None:
    assert canonical_json([{"z": 1, "a": 2}, {"y": 3}]) == b'[{"a":2,"z":1},{"y":3}]'


def test_insertion_order_does_not_matter() -> None:
    assert canonical_json({"a": 1, "b": {"x": 1, "y": 2}}) == canonical_json(
        {"b": {"y": 2, "x": 1}, "a": 1}
    )


def test_not_the_same_as_sorted_json_dumps() -> None:
    """json.dumps(sort_keys=True) sorts by code point and escapes non-ASCII: it is not JCS."""
    data = {"\ufb33": 1, "\U0001f600": 2}
    assert canonical_json(data) != json.dumps(data, sort_keys=True, separators=(",", ":")).encode()


# --- The plan JSON subset ---------------------------------------------------------------------


@pytest.mark.parametrize("value", [1.0, 0.5, float("nan"), float("inf"), [1, 2.5], {"a": 1e3}])
def test_floats_are_rejected(value: object) -> None:
    with pytest.raises(CanonicalizationError, match="floats"):
        canonical_json(value)


@pytest.mark.parametrize("value", [MAX_SAFE_INTEGER + 1, -(MAX_SAFE_INTEGER + 1), 10**30])
def test_integers_beyond_the_exact_range_are_rejected(value: int) -> None:
    with pytest.raises(CanonicalizationError, match="2\\*\\*53"):
        canonical_json(value)


@pytest.mark.parametrize("value", ["\ud800", {"k": "a\udfffb"}, {"\ud83d": 1}])
def test_lone_surrogates_are_rejected(value: object) -> None:
    with pytest.raises(CanonicalizationError, match="surrogate"):
        canonical_json(value)


@pytest.mark.parametrize(
    "value", [b"bytes", {1: "int key"}, {1, 2}, object(), MappingProxyType, (x for x in "ab")]
)
def test_non_json_values_are_rejected(value: object) -> None:
    with pytest.raises(CanonicalizationError):
        canonical_json(value)


def test_booleans_are_not_integers() -> None:
    assert canonical_json([True, 1, False, 0]) == b"[true,1,false,0]"


def test_unicode_is_not_normalised() -> None:
    """NFC 'é' and NFD 'e' + combining accent are different strings, and stay different."""
    assert canonical_json("\u00e9") != canonical_json("e\u0301")


def test_frozen_objects_are_deeply_immutable() -> None:
    frozen = freeze_json({"a": [1, {"b": [2]}]})

    assert isinstance(frozen, FrozenJsonObject)
    assert frozen["a"] == (1, FrozenJsonObject({"b": [2]}))
    with pytest.raises(TypeError):
        frozen["a"] = 1  # type: ignore[index]
    with pytest.raises(AttributeError):
        frozen["a"][1]["b"].append(3)


def test_sha256_hex_is_lowercase_and_64_chars() -> None:
    digest = sha256_hex(b"")
    assert digest == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    assert len(digest) == 64 and digest == digest.lower()
