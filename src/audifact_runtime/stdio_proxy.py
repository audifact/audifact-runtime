"""MCP stdio proxy. The harness talks to this process. This process starts the real server."""

from __future__ import annotations

import os
import signal
import subprocess
import sys
import threading
from collections import deque
from typing import Any, BinaryIO, Callable

from audifact_runtime.errors import ReceiptError, ToolServerError
from audifact_runtime.framing import read_message, write_message
from audifact_runtime.gate import Ledger, PendingFlusher
from audifact_runtime.local import LocalStore
from audifact_runtime.pending import PendingStore
from audifact_runtime.proxy import proxy_message, rpc_error

_MISSING = object()


class _FrameBridge:
    """Frames read from the harness and the tool server while a call is open.

    The exchange loop is the only consumer. It must not block on only one
    pipe: the tool server can be waiting for an answer on its stdin.
    """

    def __init__(self) -> None:
        self._cond = threading.Condition()
        self._harness: deque[Any] = deque()
        self._child: deque[Any] = deque()
        self._harness_eof = False
        self._child_eof = False

    def push_harness(self, message: Any) -> None:
        self._push(message, harness=True)

    def push_child(self, message: Any) -> None:
        self._push(message, harness=False)

    def _push(self, message: Any, *, harness: bool) -> None:
        with self._cond:
            if message is None:
                if harness:
                    self._harness_eof = True
                else:
                    self._child_eof = True
            elif harness:
                self._harness.append(message)
            else:
                self._child.append(message)
            self._cond.notify_all()

    def take_harness(self) -> Any:
        """Next harness frame, or None at EOF. Requests stay in order."""
        with self._cond:
            while not self._harness and not self._harness_eof:
                self._cond.wait()
            if self._harness:
                return self._harness.popleft()
            return None

    def wait_child_or_answer(self) -> str:
        """Block until the tool server sends a frame, or the harness sends one to forward.

        A batch with no tools/call is a harness message to forward.
        """
        with self._cond:
            while True:
                if self._child or self._child_eof:
                    return "child"
                if any(_forward_during_call(item) for item in self._harness):
                    return "harness"
                self._cond.wait()

    def child_pending(self) -> bool:
        with self._cond:
            return bool(self._child) or self._child_eof

    def pop_child(self) -> Any:
        with self._cond:
            if self._child:
                return self._child.popleft()
            if self._child_eof:
                return None
            return _MISSING

    def take_answers(self) -> list[Any]:
        """Pull harness frames to write now. Leave a tools/call queued."""
        with self._cond:
            answers: list[Any] = []
            kept: deque[Any] = deque()
            while self._harness:
                item = self._harness.popleft()
                if _forward_during_call(item):
                    answers.append(item)
                else:
                    kept.append(item)
            self._harness = kept
            return answers


def _forward_during_call(message: Any) -> bool:
    """Write this harness frame to the tool server while a call is open.

    A request or notification is passed straight through. A batch is passed
    through when none of its items is tools/call, as one message. Another
    tools/call, or a batch that contains one, stays queued until this call
    returns.
    """
    if isinstance(message, dict):
        return message.get("method") != "tools/call"
    if isinstance(message, list):
        return not any(
            isinstance(item, dict) and item.get("method") == "tools/call"
            for item in message
        )
    return False


def _read_frames(stream: BinaryIO, push: Callable[[Any], None]) -> None:
    try:
        while True:
            message = read_message(stream)
            push(message)
            if message is None:
                return
    except Exception:  # noqa: BLE001
        push(None)


class StdioUpstream:
    """Write one JSON-RPC message to a child process and read until its reply.

    Server messages that arrive before that reply are written to the harness
    immediately. While that wait is open, a harness request, response, or
    notification is written to the tool server, and the tool server's reply
    to that request is written back. A batch with no tools/call is written
    as one JSON array. Another tools/call, or a batch that contains one,
    stays queued until this reply is done, and each tools/call in it is
    gated after that.
    """

    def __init__(
        self,
        proc: subprocess.Popen[bytes],
        client_out: BinaryIO,
        bridge: _FrameBridge,
    ):
        self._proc = proc
        self._client_out = client_out
        self._bridge = bridge

    def exchange(self, message: dict[str, Any]) -> dict[str, Any] | None:
        if self._proc.stdin is None or self._proc.stdout is None:
            raise ToolServerError("The tool server is not running.")
        write_message(self._proc.stdin, message)
        if "id" not in message or "method" not in message:
            return None
        wanted = message["id"]
        while True:
            kind = self._bridge.wait_child_or_answer()
            self._forward_answers()
            if kind == "harness" and not self._bridge.child_pending():
                continue
            reply = self._bridge.pop_child()
            if reply is _MISSING:
                continue
            if reply is None:
                raise ToolServerError("The tool server closed.")
            matched, others = _split_match(reply, wanted)
            for item in others:
                write_message(self._client_out, item)
            if matched is not None:
                self._forward_answers()
                return matched

    def _forward_answers(self) -> None:
        # Do not hold the bridge lock across a pipe write.
        if self._proc.stdin is None:
            raise ToolServerError("The tool server is not running.")
        for answer in self._bridge.take_answers():
            write_message(self._proc.stdin, answer)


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
    local: LocalStore | None = None,
    agent_name: str = "audifact-runtime",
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

    if proc.stdin is None or proc.stdout is None:
        _stop_process(proc)
        raise ReceiptError(
            "Could not start the tool server. The tool was not run.",
            kind="error",
        )
    bridge = _FrameBridge()
    upstream = StdioUpstream(proc, client_out, bridge)
    readers = (
        threading.Thread(
            target=_read_frames,
            args=(client_in, bridge.push_harness),
            name="audifact-stdio-harness",
            daemon=True,
        ),
        threading.Thread(
            target=_read_frames,
            args=(proc.stdout, bridge.push_child),
            name="audifact-stdio-tool",
            daemon=True,
        ),
    )
    for reader in readers:
        reader.start()
    try:
        while True:
            message = bridge.take_harness()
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
                    local=local,
                    agent_name=agent_name,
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
