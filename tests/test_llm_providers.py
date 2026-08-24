"""Unit tests for the defensive JSON extraction used to parse LLM output.
These do not call any real API -- they only exercise pure parsing logic."""
from agents.llm_providers import _extract_json


def test_extract_plain_json():
    assert _extract_json('{"a": 1}') == {"a": 1}


def test_extract_json_with_surrounding_prose():
    text = 'Sure, here is the result:\n{"findings": []}\nLet me know if you need more.'
    assert _extract_json(text) == {"findings": []}


def test_extract_json_from_markdown_fence():
    text = '```json\n{"a": [1, 2, 3]}\n```'
    assert _extract_json(text) == {"a": [1, 2, 3]}


def test_extract_json_returns_none_on_garbage():
    assert _extract_json("not json at all") is None


def test_extract_json_empty_string():
    assert _extract_json("") is None
