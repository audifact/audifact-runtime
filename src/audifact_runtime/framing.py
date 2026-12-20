"""MCP stdio frames: one JSON-RPC message per line."""

from __future__ import annotations

import json
import sys
from typing import Any, BinaryIO

_STDIO_SKIPPED = (
    "audifact-runtime: a stdio line that was not a JSON message was skipped."
)


def read_message(stream: BinaryIO) -> dict[str, Any] | list[Any] | None:
    """Read one JSON object or array. Blank lines are skipped.

    One leading UTF-8 BOM is removed. A line that is not JSON, or that is
    not an object or an array, is logged without the line and is not
    returned. None means the stream ended.
    """
    while True:
        line = stream.readline()
        if line == b"":
            return None
        text = line.decode("utf-8", "replace").rstrip("\r\n")
        if text.startswith("\ufeff"):
            text = text[1:]
        if text == "":
            continue
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError:
            print(_STDIO_SKIPPED, file=sys.stderr)
            continue
        if not isinstance(parsed, (dict, list)):
            print(_STDIO_SKIPPED, file=sys.stderr)
            continue
        return parsed


def write_message(stream: BinaryIO, message: dict[str, Any] | list[Any]) -> None:
    """Write one JSON object or array as a single line."""
    body = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    stream.write(body)
    stream.write(b"\n")
    stream.flush()
