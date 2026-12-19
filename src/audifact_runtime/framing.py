"""MCP stdio frames: Content-Length headers, then one JSON body."""

from __future__ import annotations

import json
from typing import Any, BinaryIO


def read_message(stream: BinaryIO) -> dict[str, Any] | list[Any] | None:
    headers: dict[str, str] = {}
    while True:
        line = stream.readline()
        if line == b"":
            return None
        if line in (b"\r\n", b"\n"):
            break
        if b":" not in line:
            continue
        key, value = line.split(b":", 1)
        headers[key.decode("ascii", "replace").strip().lower()] = value.decode(
            "ascii", "replace"
        ).strip()
    length_text = headers.get("content-length")
    if length_text is None:
        return None
    try:
        length = int(length_text)
    except ValueError:
        return None
    if length < 0:
        return None
    body = stream.read(length)
    if len(body) != length:
        return None
    try:
        parsed = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None
    if not isinstance(parsed, (dict, list)):
        return None
    return parsed


def write_message(stream: BinaryIO, message: dict[str, Any] | list[Any]) -> None:
    body = json.dumps(message, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    stream.write(f"Content-Length: {len(body)}\r\n\r\n".encode("ascii"))
    stream.write(body)
    stream.flush()
