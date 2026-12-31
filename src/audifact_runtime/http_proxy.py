"""MCP streamable HTTP proxy. Gate only tools/call. Forward every other request."""

from __future__ import annotations

import json
import socket
import sys
from collections.abc import Iterable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import requests

from audifact_runtime.errors import ToolServerError
from audifact_runtime.gate import Ledger, PendingFlusher
from audifact_runtime.local import LocalStore
from audifact_runtime.pending import PendingStore
from audifact_runtime.proxy import contains_tools_call, encode_reply, proxy_message

HOP_BY_HOP = {
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "content-length",
    "host",
    "te",
    "trailer",
    "upgrade",
}

_PARSE_ERROR = (
    b'{"jsonrpc":"2.0","id":null,"error":{"code":-32700,'
    b'"message":"The MCP message was not JSON. The tool was not run."}}'
)


def _header_map(source: Any) -> dict[str, str]:
    found: dict[str, str] = {}
    for key, value in source.items():
        if key.lower() in HOP_BY_HOP:
            continue
        found[key] = value
    return found


_SSE_SKIPPED = "audifact-runtime: an SSE event was skipped."
_SSE_IGNORED = "audifact-runtime: an SSE array item was ignored."
_SSE_UNREAD = "audifact-runtime: an SSE reply was not read."


def _log_unread_sse() -> None:
    """A stream ended without a reply. The event body is not logged."""
    print(_SSE_UNREAD, file=sys.stderr)


def _data_field(line: str) -> str:
    """Value of one ``data:`` field. One leading space is the field separator."""
    value = line[5:]
    if value.startswith(" "):
        return value[1:]
    return value


def _objects_from_payload(payload: str) -> Iterator[dict[str, Any]]:
    """JSON objects in one SSE event. The event body is never logged."""
    stripped = payload.strip()
    if not stripped or stripped == "[DONE]":
        return
    try:
        parsed = json.loads(payload)
    except json.JSONDecodeError:
        print(_SSE_SKIPPED, file=sys.stderr)
        return
    if isinstance(parsed, dict):
        yield parsed
        return
    if isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict):
                yield item
            else:
                print(_SSE_IGNORED, file=sys.stderr)
        return
    print(_SSE_SKIPPED, file=sys.stderr)


def _iter_sse_events(
    lines: Iterable[str],
) -> Iterator[tuple[int, list[dict[str, Any]]]]:
    """Yield ``(event_index, objects)`` for each SSE event.

    Data lines of one event are joined with newlines. The event ends at a
    blank line, or when the line iterator ends. A JSON array is one event
    and each object in it shares that event's index. The next event is not
    read until the caller asks for the next pair.
    """
    data_lines: list[str] = []
    index = 0

    def take() -> tuple[int, list[dict[str, Any]]]:
        nonlocal index
        payload = "\n".join(data_lines)
        data_lines.clear()
        current = index
        index += 1
        return current, list(_objects_from_payload(payload))

    for line in lines:
        if isinstance(line, bytes):
            line = line.decode("utf-8", "replace")
        line = line.rstrip("\r")
        if line == "":
            if data_lines:
                yield take()
            continue
        if line.startswith("data:"):
            data_lines.append(_data_field(line))
    if data_lines:
        yield take()


def _iter_sse_indexed(
    lines: Iterable[str],
) -> Iterator[tuple[int, dict[str, Any]]]:
    """Yield ``(event_index, object)`` from SSE events.

    Objects parsed from one event share an index. Asking for another
    object after the last one in an event reads the next event. A caller
    that must not wait on a later event should use ``_iter_sse_events``
    and stop before asking for the next pair.
    """
    for event_index, objects in _iter_sse_events(lines):
        for obj in objects:
            yield event_index, obj


def _iter_sse_objects(lines: Iterable[str]) -> Iterator[dict[str, Any]]:
    """Yield JSON objects from SSE events.

    Data lines of one event are joined with newlines. The event ends at a
    blank line, or when the line iterator ends. A JSON array yields each
    object in that array.
    """
    for _event_index, obj in _iter_sse_indexed(lines):
        yield obj


def _response_lines(resp: requests.Response) -> Iterator[str]:
    for line in resp.iter_lines(decode_unicode=True):
        if line is None:
            continue
        if isinstance(line, bytes):
            line = line.decode("utf-8", "replace")
        else:
            line = str(line)
        yield line


def _parse_rpc(resp: requests.Response) -> dict[str, Any]:
    """Read a plain JSON object. An SSE body is not read here."""
    try:
        parsed = resp.json()
    except ValueError:
        raise ToolServerError("The tool server returned a response that is not JSON.") from None
    if not isinstance(parsed, dict):
        raise ToolServerError("The tool server returned a response that was not a JSON object.")
    return parsed


class _SseResponse:
    """Chunked server-sent events on the harness response, started on the first event.

    A tools/call whose stream is only the tool reply never starts this. The
    handler then returns that reply as one JSON body, as before.
    """

    def __init__(self, handler: BaseHTTPRequestHandler):
        self._handler = handler
        self.session_id: str | None = None
        self.started = False
        self.delivered = False
        self._finished = False
        # Strong references. An id() can be reused after the event is freed.
        self._sent_events: list[dict[str, Any]] = []

    def send(self, event: dict[str, Any], *, result: bool = False) -> None:
        if self._finished:
            return
        if not self.started:
            self._start()
        self._sent_events.append(event)
        if result:
            self.delivered = True
        data = b"data: " + encode_reply(event) + b"\n\n"
        self._chunk(data)

    def was_sent(self, event: dict[str, Any]) -> bool:
        return any(event is item for item in self._sent_events)

    def finish(self) -> None:
        if not self.started or self._finished:
            return
        self._chunk(b"")
        self._finished = True

    def _start(self) -> None:
        handler = self._handler
        # A small event must leave before the harness answers. Nagle would
        # hold it, and the tool server is waiting on that answer.
        handler.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        handler.send_response(200)
        handler.send_header("Content-Type", "text/event-stream")
        handler.send_header("Cache-Control", "no-cache")
        handler.send_header("Transfer-Encoding", "chunked")
        if self.session_id:
            handler.send_header("Mcp-Session-Id", self.session_id)
        handler.end_headers()
        self.started = True

    def _chunk(self, data: bytes) -> None:
        writer = self._handler.wfile
        writer.write(f"{len(data):x}\r\n".encode("ascii"))
        if data:
            writer.write(data)
        writer.write(b"\r\n")
        writer.flush()


def _iter_sse_dicts(resp: requests.Response) -> Iterator[dict[str, Any]]:
    # iter_lines keeps a data line that arrives in more than one TCP chunk.
    yield from _iter_sse_objects(_response_lines(resp))


class HttpUpstream:
    """POST one JSON-RPC message to the real MCP server."""

    def __init__(
        self,
        url: str,
        request_headers: Any,
        sink: _SseResponse | None = None,
    ):
        self._url = url
        self._request_headers = request_headers
        self._sink = sink
        self.session_id: str | None = None

    def exchange(self, message: dict[str, Any]) -> dict[str, Any] | None:
        headers = _header_map(self._request_headers)
        headers["Content-Type"] = "application/json"
        headers["Accept"] = headers.get("Accept") or "application/json, text/event-stream"
        headers["Accept-Encoding"] = "identity"
        body = encode_reply(message)
        try:
            resp = requests.post(
                self._url,
                data=body,
                headers=headers,
                timeout=None,
                allow_redirects=False,
                stream=True,
            )
        except requests.RequestException:
            raise ToolServerError("The tool server rejected the call.") from None
        try:
            session_id = resp.headers.get("Mcp-Session-Id")
            if session_id:
                self.session_id = session_id
                if self._sink is not None:
                    self._sink.session_id = session_id
            ctype = resp.headers.get("Content-Type", "")
            is_sse = "text/event-stream" in ctype
            if is_sse and message.get("method") == "tools/call" and "id" in message:
                return self._exchange_sse(resp, message["id"])
            if is_sse:
                return self._read_sse_reply(resp, message)
            return _parse_rpc(resp)
        finally:
            resp.close()

    def _exchange_sse(self, resp: requests.Response, wanted: Any) -> dict[str, Any]:
        """Forward server requests and notifications until the tool reply.

        The tool reply is the first object whose id matches this call and
        which has no method. Objects before it are forwarded. A later
        object in that same event is forwarded when its method is a string.
        Reading stops at the end of that event. A later event is not read,
        so a stream that stays open does not hold the call. When that
        event's reply was not already on the stream and nothing after it
        is forwarded, the caller returns the reply as JSON.
        """
        try:
            # objects is one whole event. Returning does not ask for the
            # next event, so an open stream still ends at the reply.
            for _event_index, objects in _iter_sse_events(_response_lines(resp)):
                reply: dict[str, Any] | None = None
                trailing: list[dict[str, Any]] = []
                for obj in objects:
                    is_reply = (
                        reply is None
                        and obj.get("id") == wanted
                        and "method" not in obj
                    )
                    if is_reply:
                        reply = obj
                        continue
                    if reply is None:
                        if self._sink is not None:
                            self._sink.send(obj)
                        continue
                    if isinstance(obj.get("method"), str) and self._sink is not None:
                        trailing.append(obj)
                if reply is None:
                    continue
                if self._sink is not None and (self._sink.started or trailing):
                    # result=True marks the reply delivered. was_sent then
                    # keeps the batch path from sending that reply again.
                    self._sink.send(reply, result=True)
                    for note in trailing:
                        self._sink.send(note)
                return reply
        except requests.RequestException:
            raise ToolServerError("The tool server rejected the call.") from None
        _log_unread_sse()
        if self._sink is not None and self._sink.started:
            raise ToolServerError("The tool server closed.")
        raise ToolServerError("The tool server returned a response that is not JSON.")

    def _read_sse_reply(
        self,
        resp: requests.Response,
        message: dict[str, Any],
    ) -> dict[str, Any] | None:
        """Read a message that is not the gated tools/call.

        Uses the shared SSE parser. A message with an id returns the object
        whose id matches and which has no method. A later notification is
        forwarded, not returned in its place. A message with no id returns
        no reply. Server requests and notifications are forwarded. If an id
        was set and no matching reply arrives, the read fails and is logged.
        The event body is not logged.
        """
        has_id = "id" in message
        wanted = message.get("id") if has_id else None
        matched: dict[str, Any] | None = None
        try:
            for event in _iter_sse_dicts(resp):
                is_reply = (
                    has_id
                    and matched is None
                    and event.get("id") == wanted
                    and "method" not in event
                )
                if is_reply:
                    matched = event
                    continue
                if isinstance(event.get("method"), str) and self._sink is not None:
                    self._sink.send(event)
        except requests.RequestException:
            if matched is not None:
                return matched
            raise ToolServerError(
                "The tool server returned a response that is not JSON."
            ) from None
        if not has_id:
            return None
        if matched is None:
            _log_unread_sse()
            raise ToolServerError("The tool server returned a response that is not JSON.")
        return matched


class RuntimeHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def _raw_exchange(
    method: str,
    url: str,
    request_headers: Any,
    body: bytes | None,
) -> tuple[int, list[tuple[str, str]], bytes]:
    headers = _header_map(request_headers)
    headers["Accept-Encoding"] = "identity"
    try:
        resp = requests.request(
            method,
            url,
            data=body,
            headers=headers,
            timeout=None,
            allow_redirects=False,
            stream=True,
        )
    except requests.RequestException:
        raise ToolServerError("The tool server rejected the call.") from None
    try:
        resp.raw.decode_content = False
        payload = resp.raw.read()
    finally:
        resp.close()
    forwarded = [
        (key, value)
        for key, value in resp.headers.items()
        if key.lower() not in HOP_BY_HOP
    ]
    return resp.status_code, forwarded, payload


def make_handler(
    upstream: str,
    ledger: Ledger,
    timeout: float,
    pending: PendingStore | None = None,
    flusher: PendingFlusher | None = None,
    local: LocalStore | None = None,
    agent_name: str = "audifact-runtime",
) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt: str, *args: Any) -> None:
            return None

        def _send(self, status: int, headers: list[tuple[str, str]], body: bytes) -> None:
            self.send_response(status)
            for key, value in headers:
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_body(self) -> bytes | None:
            raw_length = self.headers.get("Content-Length")
            if raw_length is None:
                return None
            try:
                length = int(raw_length)
            except ValueError:
                return None
            if length < 0:
                return None
            return self.rfile.read(length)

        def _proxy_raw(self, method: str, body: bytes | None) -> None:
            try:
                status, headers, payload = _raw_exchange(method, upstream, self.headers, body)
            except ToolServerError:
                message = b'{"error":"The tool server rejected the call."}'
                self._send(502, [("Content-Type", "application/json")], message)
                return
            self._send(status, headers, payload)

        def do_POST(self) -> None:  # noqa: N802
            body = self._read_body()
            if body is None:
                self._send(400, [("Content-Type", "application/json")], _PARSE_ERROR)
                return
            try:
                message = json.loads(body)
            except json.JSONDecodeError:
                self._send(400, [("Content-Type", "application/json")], _PARSE_ERROR)
                return
            if not isinstance(message, (dict, list)):
                self._send(400, [("Content-Type", "application/json")], _PARSE_ERROR)
                return
            if not contains_tools_call(message):
                self._proxy_raw("POST", body)
                return
            sse = _SseResponse(self)
            tool_upstream = HttpUpstream(upstream, self.headers, sse)
            try:
                reply = proxy_message(
                    message,
                    tool_upstream,
                    ledger,
                    timeout=timeout,
                    pending=pending,
                    flusher=flusher,
                    local=local,
                    agent_name=agent_name,
                )
            except ToolServerError:
                if sse.started:
                    req_id = message.get("id") if isinstance(message, dict) else None
                    sse.send(
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "error": {
                                "code": -32000,
                                "message": "The tool server rejected the call.",
                            },
                        }
                    )
                    sse.finish()
                    return
                self._send(
                    502,
                    [("Content-Type", "application/json")],
                    b'{"error":"The tool server rejected the call."}',
                )
                return
            if sse.started:
                if isinstance(reply, list):
                    pending_replies: list[Any] = reply
                elif isinstance(reply, dict):
                    pending_replies = [reply]
                else:
                    pending_replies = []
                for item in pending_replies:
                    if isinstance(item, dict) and not sse.was_sent(item):
                        sse.send(item)
                sse.finish()
                return
            if reply is None:
                self._send(202, [("Content-Type", "application/json")], b"")
                return
            headers = [("Content-Type", "application/json")]
            if tool_upstream.session_id:
                headers.append(("Mcp-Session-Id", tool_upstream.session_id))
            self._send(200, headers, encode_reply(reply))

        def do_GET(self) -> None:  # noqa: N802
            self._proxy_raw("GET", None)

        def do_DELETE(self) -> None:  # noqa: N802
            self._proxy_raw("DELETE", None)

    return Handler


def serve_http(
    host: str,
    port: int,
    upstream: str,
    ledger: Ledger,
    timeout: float,
    pending: PendingStore | None = None,
    flusher: PendingFlusher | None = None,
    local: LocalStore | None = None,
    agent_name: str = "audifact-runtime",
) -> RuntimeHTTPServer:
    handler = make_handler(
        upstream,
        ledger,
        timeout,
        pending,
        flusher,
        local,
        agent_name,
    )
    return RuntimeHTTPServer((host, port), handler)


def parse_listen(value: str) -> tuple[str, int]:
    if value.startswith("["):
        host, sep, port_text = value[1:].partition("]:")
        if not sep or not host:
            raise ValueError("listen address must look like 127.0.0.1:8765")
    else:
        host, sep, port_text = value.rpartition(":")
        if not sep or not host:
            raise ValueError("listen address must look like 127.0.0.1:8765")
    try:
        port = int(port_text)
    except ValueError:
        raise ValueError("listen address must look like 127.0.0.1:8765") from None
    if port < 0 or port > 65535:
        raise ValueError("listen port is out of range")
    return host, port
