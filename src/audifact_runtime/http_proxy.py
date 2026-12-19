"""MCP streamable HTTP proxy. Gate only tools/call. Forward every other request."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import requests

from audifact_runtime.errors import ToolServerError
from audifact_runtime.gate import Ledger, PendingFlusher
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


def _last_sse_json(text: str) -> dict[str, Any]:
    found: dict[str, Any] | None = None
    for line in text.splitlines():
        if not line.startswith("data:"):
            continue
        data = line[5:].strip()
        if not data or data == "[DONE]":
            continue
        try:
            parsed = json.loads(data)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, dict):
            found = parsed
    if found is None:
        raise ToolServerError("The tool server returned a response that is not JSON.")
    return found


def _parse_rpc(resp: requests.Response) -> dict[str, Any]:
    ctype = resp.headers.get("Content-Type", "")
    try:
        if "text/event-stream" in ctype:
            parsed: Any = _last_sse_json(resp.text)
        else:
            parsed = resp.json()
    except (ValueError, ToolServerError):
        raise ToolServerError("The tool server returned a response that is not JSON.") from None
    if not isinstance(parsed, dict):
        raise ToolServerError("The tool server returned a response that was not a JSON object.")
    return parsed


class HttpUpstream:
    """POST one JSON-RPC message to the real MCP server."""

    def __init__(self, url: str, request_headers: Any):
        self._url = url
        self._request_headers = request_headers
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
            )
        except requests.RequestException:
            raise ToolServerError("The tool server rejected the call.") from None
        session_id = resp.headers.get("Mcp-Session-Id")
        if session_id:
            self.session_id = session_id
        try:
            return _parse_rpc(resp)
        finally:
            resp.close()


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
            tool_upstream = HttpUpstream(upstream, self.headers)
            try:
                reply = proxy_message(
                    message,
                    tool_upstream,
                    ledger,
                    timeout=timeout,
                    pending=pending,
                    flusher=flusher,
                )
            except ToolServerError:
                self._send(
                    502,
                    [("Content-Type", "application/json")],
                    b'{"error":"The tool server rejected the call."}',
                )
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
) -> RuntimeHTTPServer:
    handler = make_handler(upstream, ledger, timeout, pending, flusher)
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
