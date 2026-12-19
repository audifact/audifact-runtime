"""Canonical hashes. These bytes are the receipt binding."""

import hashlib
import json

import pytest

from audifact_runtime.hashing import (
    canonical_json_bytes,
    result_sha256,
    sha256_hex,
    short_label,
    tool_call_sha256,
)

WEATHER_BYTES = b'{"arguments":{"city":"Paris"},"tool":"weather"}'
WEATHER_HASH = "653758100348c2e289eed243cb27cd8baf93a63c10d4e5334f560b282681c1b8"
RESULT_BYTES = b'{"ok":true,"temp_c":18}'
RESULT_HASH = "b6306ee17809f52ccf6e879756d7156e01a0279b4715d0dfaafa96fa197503fe"


def test_documented_weather_hash():
    digest = tool_call_sha256("weather", {"city": "Paris"})
    assert canonical_json_bytes({"arguments": {"city": "Paris"}, "tool": "weather"}) == WEATHER_BYTES
    assert digest == WEATHER_HASH
    assert digest == hashlib.sha256(WEATHER_BYTES).hexdigest()


def test_result_hash_matches_code_execution_rules():
    result = {"ok": True, "temp_c": 18}
    assert canonical_json_bytes(result) == RESULT_BYTES
    assert result_sha256(result) == RESULT_HASH
    text = json.dumps(result, sort_keys=True, separators=(",", ":"))
    assert sha256_hex(text.encode("utf-8")) == RESULT_HASH
    assert not text.endswith("\n")


def test_short_label_truncates():
    assert short_label("weather") == "weather"
    assert short_label("  ") == "tool"
    long_name = "a" * 90
    assert short_label(long_name) == ("a" * 77) + "..."
    assert len(short_label(long_name)) == 80


def test_non_json_arguments_raise():
    with pytest.raises(TypeError):
        tool_call_sha256("weather", {"bad": {1, 2}})
