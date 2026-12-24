from __future__ import annotations

import contextlib
import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st

from mcpaudit.ingest.jsonparse import JsonParseError, parse_json

json_values = st.recursive(
    st.none()
    | st.booleans()
    | st.integers()
    | st.floats(allow_nan=False, allow_infinity=False)
    | st.text(),
    lambda children: (
        st.lists(children, max_size=5) | st.dictionaries(st.text(max_size=8), children, max_size=5)
    ),
    max_leaves=30,
)


@settings(max_examples=300, deadline=None)
@given(json_values)
def test_matches_stdlib_on_valid_json(value: object) -> None:
    text = json.dumps(value, indent=1)
    assert parse_json(text).value == json.loads(text)


@settings(max_examples=300, deadline=None)
@given(st.text(max_size=200))
def test_never_raises_anything_but_parse_error(text: str) -> None:
    with contextlib.suppress(JsonParseError):
        parse_json(text)


def test_positions_are_one_based_line_and_column() -> None:
    parsed = parse_json('{\n  "a": {\n    "b": [1, "x"]\n  }\n}')
    assert parsed.positions[""] == (1, 1)
    assert parsed.positions["/a"] == (2, 8)
    assert parsed.positions["/a/b/1"] == (3, 14)


def test_pointer_escaping_in_positions() -> None:
    parsed = parse_json('{"a/b": {"c~d": 1}}')
    assert "/a~1b/c~0d" in parsed.positions


def test_duplicate_keys_reported_last_value_wins() -> None:
    parsed = parse_json('{"s": {"x": 1, "x": 2, "x": 3}}')
    assert parsed.value == {"s": {"x": 3}}
    assert len(parsed.duplicates) == 1
    pointer, key, positions = parsed.duplicates[0]
    assert (pointer, key) == ("/s", "x")
    assert len(positions) == 3


def test_jsonc_comments_and_trailing_commas() -> None:
    text = '// head\n{\n "a": [1, 2,], /* block */\n "b": 2,\n}'
    parsed = parse_json(text)
    assert parsed.value == {"a": [1, 2], "b": 2}
    assert parsed.used_jsonc


@pytest.mark.parametrize("text", ['{"a": 1,}', "[1,]", '// c\n{"a": 1}'])
def test_strict_mode_rejects_jsonc(text: str) -> None:
    with pytest.raises(JsonParseError):
        parse_json(text, allow_jsonc=False)


@pytest.mark.parametrize(
    "text",
    [
        "",
        "   ",
        "{",
        '{"a"}',
        '{"a": }',
        "[1 2]",
        "{'a': 1}",
        '{"a": 1} x',
        "NaN",
        "Infinity",
        '"\\x"',
        '"unterminated',
        "/* never closed",
        "01",
        "1.",
        "-",
        "tru",
        '{"a": 1,,}',
        '"tab\there"',
    ],
)
def test_malformed_inputs_raise_parse_error(text: str) -> None:
    with pytest.raises(JsonParseError) as info:
        parse_json(text)
    assert info.value.line is not None


def test_error_messages_never_echo_content() -> None:
    secret = "gh" + "p_" + "SECRET" * 6  # assembled so no token-shaped literal is stored
    with pytest.raises(JsonParseError) as info:
        parse_json('{"token": "' + secret + '" oops}')
    assert secret not in str(info.value)
    assert secret not in info.value.message


def test_depth_limit() -> None:
    with pytest.raises(JsonParseError) as info:
        parse_json("[" * 65 + "]" * 65, max_depth=64)
    assert info.value.code == "limit.json_depth"
    assert parse_json("[" * 64 + "]" * 64, max_depth=64).value is not None


def test_deep_nesting_beyond_recursion_limit_is_contained() -> None:
    with pytest.raises(JsonParseError) as info:
        parse_json("[" * 100_000, max_depth=256)
    assert info.value.code == "limit.json_depth"


def test_string_length_limit() -> None:
    with pytest.raises(JsonParseError) as info:
        parse_json('"' + "a" * 101 + '"', max_string_length=100)
    assert info.value.code == "limit.string_length"


def test_huge_integer_is_a_parse_error_not_a_crash() -> None:
    with pytest.raises(JsonParseError) as info:
        parse_json("1" * 5000)
    assert info.value.code == "limit.number_size"


def test_unicode_escapes_and_bom_free_text() -> None:
    assert parse_json('"\\u00e9\\ud83d\\ude00"').value == "é😀"
