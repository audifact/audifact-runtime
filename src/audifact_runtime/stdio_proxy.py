"""MCP stdio proxy. The harness talks to this process. This process starts the real server."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from typing import Any, BinaryIO

from audifact_runtime.errors import ReceiptError, ToolServerError
from audifact_runtime.framing import read_message, write_message
from audifact_runtime.gate import Ledger, PendingFlusher
from audifact_runtime.pending import PendingStore
from audifact_runtime.proxy import proxy_message, rpc_error


class StdioUpstream:
    """Write one JSON-RPC message to a child process and read until its reply.

    Server messages that arrive before that reply are written to the harness
    immediately. A client notification, or a client response, is written and
    not waited on.
    """

    def __init__(self, proc: subprocess.Popen[bytes], client_out: BinaryIO):
        self._proc = proc
        self._client_out = client_out

    def exchange(self, message: dict[str, Any]) -> dict[str, Any] | None:
        if self._proc.stdin is None or self._proc.stdout is None:
            raise ToolServerError("The tool server is not running.")
        write_message(self._proc.stdin, message)
        if "id" not in message or "method" not in message:
            return None
        wanted = message["id"]
        while True:
            reply = read_message(self._proc.stdout)
            if reply is None:
                raise ToolServerError("The tool server closed.")
            matched, others = _split_match(reply, wanted)
            for item in others:
                write_message(self._client_out, item)
            if matched is not None:
                return matched


def _split_match(
    reply: dict[str, Any] | list[Any],
    wanted: Any,
) -> tuple[dict[str, Any] | None, list[dict[str, Any]]]:
    items = reply if isinstance(reply, list) else [reply]
    matched: dict[str, Any] | None = None
    others: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        if matched is None and item.get("id") == wanted and "method" not in item:
            matched = item
            continue
        others.append(item)
    return matched, others


def _stop_process(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except (OSError, ProcessLookupError):
        proc.terminate()
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (OSError, ProcessLookupError):
            proc.kill()
        proc.wait(timeout=2)


def serve_stdio(
    command: list[str],
    ledger: Ledger,
    timeout: float,
    *,
    stdin: BinaryIO | None = None,
    stdout: BinaryIO | None = None,
    env: dict[str, str] | None = None,
    pending: PendingStore | None = None,
    flusher: PendingFlusher | None = None,
) -> None:
    """Proxy MCP frames from ``stdin`` to a child server. Gate only tools/call.

    When ``stdout`` is omitted, MCP frames stay on the original binary stdout
    and text prints go to stderr. The SDK writes a startup line to stdout,
    which would break stdio framing.
    """
    if not command:
        raise ReceiptError(
            "No tool server command was given. The tool was not run.",
            kind="error",
        )
    client_in = stdin if stdin is not None else sys.stdin.buffer
    if stdout is None:
        client_out = sys.stdout.buffer
        sys.stdout = sys.stderr
    else:
        client_out = stdout

    try:
        proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,
            env=env,
            bufsize=0,
            start_new_session=True,
        )
    except OSError:
        raise ReceiptError(
            "Could not start the tool server. The tool was not run.",
            kind="error",
        ) from None

    upstream = StdioUpstream(proc, client_out)
    try:
        while True:
            message = read_message(client_in)
            if message is None:
                break
            try:
                reply = proxy_message(
                    message,
                    upstream,
                    ledger,
                    timeout=timeout,
                    pending=pending,
                    flusher=flusher,
                )
            except ToolServerError:
                print("The tool server closed.", file=sys.stderr)
                if isinstance(message, dict) and "id" in message:
                    write_message(
                        client_out,
                        rpc_error(message.get("id"), "The tool server closed."),
                    )
                break
            if reply is not None:
                write_message(client_out, reply)
    finally:
        _stop_process(proc)
