"""Canonical hashes for a tool call and its result.

Same byte rules as the code-execution ``result_sha256`` field: UTF-8 of
``json.dumps(value, sort_keys=True, separators=(",", ":"))`` with no
trailing newline.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any


def canonical_json_bytes(value: Any) -> bytes:
    """Return canonical JSON bytes, or raise TypeError if the value is not JSON."""
    try:
        text = json.dumps(
            value,
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise TypeError("value is not JSON") from exc
    return text.encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tool_call_sha256(tool_name: str, arguments: Any) -> str:
    """SHA-256 of the tool name and arguments. Arguments are not stored."""
    payload = {"arguments": arguments, "tool": tool_name}
    return sha256_hex(canonical_json_bytes(payload))


def result_sha256(result: Any) -> str:
    """SHA-256 of a JSON result. The result itself is not stored."""
    return sha256_hex(canonical_json_bytes(result))


def short_label(tool_name: str, limit: int = 80) -> str:
    """A short label for the receipt. Not a copy of the arguments."""
    name = (tool_name or "").strip() or "tool"
    if len(name) <= limit:
        return name
    return name[: limit - 3] + "..."
