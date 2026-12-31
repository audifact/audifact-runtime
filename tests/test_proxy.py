"""MCP proxy: gate tools/call, pass everything else through."""

import contextlib
import gc
import io
import json
import os
import socket
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import requests

from audifact_runtime.framing import read_message, write_message
from audifact_runtime.gate import DECISION_TIMEOUT, PendingFlusher
from audifact_runtime.hashing import result_sha256, tool_call_sha256
from audifact_runtime.http_proxy import serve_http
from audifact_runtime.pending import PendingOutcome, PendingStore
from audifact_runtime.proxy import proxy_message
from audifact_runtime.stdio_proxy import serve_stdio
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_gate import FakeLedger  # noqa: E402
from test_pending import ScriptedLedger  # noqa: E402

SRC = Path(__file__).resolve().parents[1] / "src"

SERVER_SCRIPT = """
import os
import sys

sys.path.insert(0, os.environ["RUNTIME_SRC"])
from audifact_runtime.framing import read_message, write_message

log_path = os.environ["CALL_LOG"]
while True:
    msg = read_message(sys.stdin.buffer)
    if msg is None:
        break
    method = msg.get("method")
    if method == "tools/call":
        with open(log_path, "a", encoding="utf-8") as handle:
            handle.write(msg["params"]["name"] + "\\n")
        name = msg["params"]["name"]
        if name == "boom":
            result = {"isError": True, "content": [{"type": "text", "text": "nope"}]}
        else:
            result = {"content": [{"type": "text", "text": "ok"}]}
        write_message(
            sys.stdout.buffer,
            {"jsonrpc": "2.0", "id": msg["id"], "result": result},
        )
        continue
    if "id" not in msg:
        continue
    write_message(
        sys.stdout.buffer,
        {"jsonrpc": "2.0", "id": msg["id"], "result": {"method": method}},
    )
"""


class FakeUpstream:
    def __init__(self, ledger=None, fail=False, response=None):
        self.ledger = ledger
        self.fail = fail
        self.response = response
        self.messages = []

    def exchange(self, message):
        if message.get("method") == "tools/call" and self.ledger is not None:
            assert self.ledger.order == ["decision"]
        self.messages.append(message)
        if self.fail:
            raise RuntimeError("SUPERSECRETBODY")
        if "id" not in message or "method" not in message:
            return None
        if self.response is not None:
            return self.response
        return {
            "jsonrpc": "2.0",
            "id": message["id"],
            "result": {"method": message.get("method")},
        }


def test_non_tool_messages_pass_through():
    ledger = FakeLedger()
    upstream = FakeUpstream()
    methods = ["initialize", "tools/list", "resources/read", "ping"]
    for method in methods:
        reply = proxy_message(
            {"jsonrpc": "2.0", "id": method, "method": method, "params": {}},
            upstream,
            ledger,
            timeout=2,
        )
        assert reply["result"]["method"] == method
    assert (
        proxy_message(
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            upstream,
            ledger,
            timeout=2,
        )
        is None
    )
    assert ledger.decisions == []
    assert [item["method"] for item in upstream.messages] == methods + [
        "notifications/initialized"
    ]


@pytest.mark.parametrize("mode", ["timeout", "error", "rejected", "nohash", "explode"])
def test_tools_call_does_not_run_without_a_receipt(mode):
    ledger = FakeLedger(mode=mode)
    upstream = FakeUpstream()
    reply = proxy_message(_call(9, password="SUPERSECRETARG"), upstream, ledger, timeout=2)
    assert upstream.messages == []
    assert "error" in reply
    assert "SUPERSECRETARG" not in json.dumps(reply)
    assert ledger.outcomes == []
    if mode == "timeout":
        assert reply["error"]["message"] == DECISION_TIMEOUT


def test_tools_call_runs_after_receipt():
    ledger = FakeLedger()
    upstream = FakeUpstream(ledger=ledger)
    arguments = {"city": "Paris", "password": "SUPERSECRETARG"}
    reply = proxy_message(_call(4, arguments=arguments), upstream, ledger, timeout=2)
    assert upstream.messages[0]["method"] == "tools/call"
    assert reply["result"]["method"] == "tools/call"
    assert ledger.order == ["decision", "outcome"]
    assert ledger.outcomes[0]["decision_event_hash"] == ledger_hash()
    assert ledger.outcomes[0]["success"] is True
    assert ledger.decisions[0]["tool_call_sha256"] == tool_call_sha256("weather", arguments)
    assert "SUPERSECRETARG" not in json.dumps(ledger.decisions)


def test_failed_tool_failure_outcome_through_proxy():
    ledger = FakeLedger()
    upstream = FakeUpstream(fail=True)
    reply = proxy_message(_call(5), upstream, ledger, timeout=2)
    assert len(upstream.messages) == 1
    assert reply["error"]["message"] == "The tool failed."
    assert "SUPERSECRET" not in json.dumps(reply)
    assert ledger.outcomes[0]["success"] is False
    assert ledger.outcomes[0]["decision_event_hash"] == ledger_hash()
    assert ledger.outcomes[0]["result_sha256"] == result_sha256({"error_type": "RuntimeError"})


def test_is_error_result_is_returned_and_recorded_as_failure():
    ledger = FakeLedger()
    payload = {
        "jsonrpc": "2.0",
        "id": 6,
        "result": {"isError": True, "content": [{"type": "text", "text": "nope"}]},
    }
    upstream = FakeUpstream(response=payload)
    reply = proxy_message(_call(6), upstream, ledger, timeout=2)
    assert reply == payload
    assert ledger.outcomes[0]["success"] is False
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(payload)


def test_batch_splits_tool_calls():
    ledger = FakeLedger()
    upstream = FakeUpstream(ledger=ledger)
    reply = proxy_message(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            _call(2),
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
        ],
        upstream,
        ledger,
        timeout=2,
    )
    assert [item["id"] for item in reply] == [1, 2]
    assert [item["method"] for item in upstream.messages] == [
        "tools/list",
        "tools/call",
        "notifications/initialized",
    ]
    assert ledger.order == ["decision", "outcome"]


def test_notification_tools_call_blocked_has_no_reply():
    upstream = FakeUpstream()
    reply = proxy_message(
        {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "weather", "arguments": {}}},
        upstream,
        FakeLedger(mode="rejected"),
        timeout=2,
    )
    assert reply is None
    assert upstream.messages == []


def test_missing_tool_name_does_not_run():
    ledger = FakeLedger()
    upstream = FakeUpstream()
    reply = proxy_message(
        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {}},
        upstream,
        ledger,
        timeout=2,
    )
    assert "missing a tool name" in reply["error"]["message"]
    assert upstream.messages == []
    assert ledger.decisions == []


def test_framing_roundtrip(capsys):
    buf = io.BytesIO()
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"q": "cafe"}}
    write_message(buf, message)
    written = buf.getvalue()
    assert written.endswith(b"\n")
    assert written.count(b"\n") == 1
    assert b"Content-Length" not in written
    buf.seek(0)
    assert read_message(buf) == message

    buf = io.BytesIO()
    batch = [message, {"jsonrpc": "2.0", "method": "notifications/initialized"}]
    write_message(buf, batch)
    assert buf.getvalue().count(b"\n") == 1
    buf.seek(0)
    assert read_message(buf) == batch

    raw = b"\nSUPERSECRETLIN\n1\n" + json.dumps(message).encode("utf-8") + b"\n"
    assert b"Content-Length" not in raw
    skipped = io.BytesIO(raw)
    assert read_message(skipped) == message
    logged = capsys.readouterr().err
    assert logged.count(
        "a stdio line that was not a JSON message was skipped."
    ) == 2
    assert "SUPERSECRETLIN" not in logged


def test_framing_strips_a_leading_bom(capsys):
    message = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}
    payload = json.dumps(message).encode("utf-8")
    bom = "\ufeff".encode("utf-8")
    buf = io.BytesIO()
    write_message(buf, message)
    assert not buf.getvalue().startswith(bom)
    first = io.BytesIO(bom + payload + b"\n")
    assert read_message(first) == message
    only_bom = io.BytesIO(bom + b"\n" + payload + b"\n")
    assert read_message(only_bom) == message
    logged = capsys.readouterr().err
    assert "a stdio line that was not a JSON message was skipped." not in logged


@pytest.mark.parametrize(
    "message",
    [
        {"jsonrpc": "2.0", "method": "tools/call"},
        {"jsonrpc": "2.0", "method": "tools/call", "params": {}},
        {"jsonrpc": "2.0", "method": "tools/call", "params": []},
        {"jsonrpc": "2.0", "method": "tools/call", "params": {"name": ""}},
        {
            "jsonrpc": "2.0",
            "method": "tools/call",
            "params": {"name": 3, "arguments": {"password": "SUPERSECRETARG"}},
        },
    ],
)
def test_ignored_tools_call_without_a_name_keeps_the_plain_log(message, capsys):
    upstream = FakeUpstream()
    ledger = FakeLedger()
    reply = proxy_message(message, upstream, ledger, timeout=2)
    logged = capsys.readouterr().err
    assert reply is None
    assert upstream.messages == []
    assert ledger.decisions == []
    assert ledger.outcomes == []
    assert "a tools/call with no id was ignored." in logged
    assert 'tools/call "' not in logged
    assert "SUPERSECRETARG" not in logged


def test_tools_call_with_id_zero_is_gated():
    ledger = FakeLedger()
    upstream = FakeUpstream(ledger=ledger)
    arguments = {"city": "Paris", "password": "SUPERSECRETARG"}
    reply = proxy_message(_call(0, arguments=arguments), upstream, ledger, timeout=2)
    assert upstream.messages[0]["id"] == 0
    assert upstream.messages[0]["method"] == "tools/call"
    assert reply["id"] == 0
    assert ledger.order == ["decision", "outcome"]
    assert len(ledger.decisions) == 1
    assert ledger.outcomes[0]["success"] is True
    assert "SUPERSECRETARG" not in json.dumps(ledger.decisions)


def test_non_tool_with_null_id_is_still_forwarded():
    upstream = FakeUpstream()
    message = {"jsonrpc": "2.0", "id": None, "method": "ping"}
    reply = proxy_message(message, upstream, FakeLedger(), timeout=2)
    assert upstream.messages == [message]
    assert reply["id"] is None
    assert reply["result"]["method"] == "ping"


def test_stdio_proxy_gates_and_forwards(tmp_path):
    script = tmp_path / "server.py"
    script.write_text(SERVER_SCRIPT)
    log = tmp_path / "calls.log"
    ledger = FakeLedger()
    parent_in_r, parent_in_w = os.pipe()
    parent_out_r, parent_out_w = os.pipe()
    env = os.environ.copy()
    env["RUNTIME_SRC"] = str(SRC)
    env["CALL_LOG"] = str(log)
    thread = threading.Thread(
        target=serve_stdio,
        args=([sys.executable, str(script)], ledger, 2.0),
        kwargs={
            "stdin": os.fdopen(parent_in_r, "rb", buffering=0),
            "stdout": os.fdopen(parent_out_w, "wb", buffering=0),
            "env": env,
        },
        daemon=True,
    )
    thread.start()
    writer = os.fdopen(parent_in_w, "wb", buffering=0)
    reader = os.fdopen(parent_out_r, "rb", buffering=0)
    try:
        write_message(writer, {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}})
        assert _read_frame(reader)["result"]["method"] == "initialize"
        write_message(writer, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
        assert _read_frame(reader)["result"]["method"] == "tools/list"
        write_message(
            writer,
            {"jsonrpc": "2.0", "id": 3, "method": "resources/read", "params": {"uri": "memo://x"}},
        )
        assert _read_frame(reader)["result"]["method"] == "resources/read"
        assert ledger.decisions == []
        write_message(writer, _call(4, arguments={"city": "Paris", "password": "SUPERSECRETARG"}))
        tool = _read_frame(reader)
        assert tool["result"]["content"][0]["text"] == "ok"
        assert log.read_text(encoding="utf-8").splitlines() == ["weather"]
        assert ledger.order == ["decision", "outcome"]
        assert "SUPERSECRETARG" not in json.dumps(ledger.decisions)
        assert ledger.outcomes[0]["success"] is True
        write_message(writer, _call(5, name="boom"))
        failed = _read_frame(reader)
        assert failed["result"]["isError"] is True
        assert ledger.outcomes[-1]["success"] is False
        assert ledger.outcomes[-1]["decision_event_hash"] == ledger_hash()
    finally:
        writer.close()
        thread.join(timeout=3)
        reader.close()
    assert not thread.is_alive()


def test_http_proxy_gates_and_forwards():
    order = []
    tool_bodies = []
    tool_keys = []
    tool_sessions = []
    audi_bodies = []
    audi_keys = []

    class ToolHandler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers["Content-Length"]))
            tool_bodies.append(body)
            tool_keys.append(self.headers.get("X-API-Key"))
            tool_sessions.append(self.headers.get("Mcp-Session-Id"))
            message = json.loads(body)
            order.append("tool:" + message["method"])
            if message["method"] == "tools/call" and self.server.sse:  # type: ignore[attr-defined]
                payload = (
                    'data: {"jsonrpc":"2.0","id":%s,"result":{"content":[{"type":"text","text":"sse"}]}}\n\n'
                    % message["id"]
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "text/event-stream")
                self.send_header("Content-Length", str(len(payload)))
                self.send_header("Mcp-Session-Id", "sess-1")
                self.end_headers()
                self.wfile.write(payload)
                return
            if message["method"] == "tools/call":
                result = {"content": [{"type": "text", "text": "ok"}]}
            else:
                result = {"method": message["method"]}
            payload = json.dumps(
                {"jsonrpc": "2.0", "id": message["id"], "result": result}
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Mcp-Session-Id", "sess-1")
            self.end_headers()
            self.wfile.write(payload)

        def do_GET(self):  # noqa: N802
            body = b"events"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, fmt, *args):
            return None

    class AudiHandler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers["Content-Length"]))
            audi_bodies.append(body)
            audi_keys.append(self.headers.get("X-API-Key"))
            message = json.loads(body)
            name = message["params"]["name"]
            order.append(name)
            if self.server.reject and name == "log_decision":  # type: ignore[attr-defined]
                payload = {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "error": {"code": "POLICY", "message": "SUPERSECRETARG"},
                }
                raw = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            digest = __import__("hashlib").sha256(body).hexdigest()
            raw = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"structuredContent": {"event_hash": digest}},
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, fmt, *args):
            return None

    tool_httpd = ThreadingHTTPServer(("127.0.0.1", 0), ToolHandler)
    audi_httpd = ThreadingHTTPServer(("127.0.0.1", 0), AudiHandler)
    tool_httpd.sse = False  # type: ignore[attr-defined]
    tool_httpd.daemon_threads = True
    audi_httpd.reject = False  # type: ignore[attr-defined]
    audi_httpd.daemon_threads = True
    tool_thread = threading.Thread(target=tool_httpd.serve_forever, daemon=True)
    audi_thread = threading.Thread(target=audi_httpd.serve_forever, daemon=True)
    tool_thread.start()
    audi_thread.start()
    from audifact_runtime.ledger import ManagedLedger

    ledger = ManagedLedger(
        api_key="audifact-test-key",
        base_url=f"http://127.0.0.1:{audi_httpd.server_address[1]}",
        agent_name="audifact-runtime",
    )
    proxy = serve_http(
        "127.0.0.1",
        0,
        f"http://127.0.0.1:{tool_httpd.server_address[1]}/mcp",
        ledger,
        2.0,
    )
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()
    base = f"http://127.0.0.1:{proxy.server_address[1]}/mcp"
    try:
        init_body = b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"z":1,"a":2}}'
        init = requests.post(
            base,
            data=init_body,
            headers={"Content-Type": "application/json", "X-API-Key": "tool-key"},
            timeout=2,
        )
        assert init.status_code == 200
        assert init.json()["result"]["method"] == "initialize"
        assert tool_bodies[0] == init_body
        assert tool_keys[0] == "tool-key"
        assert order == ["tool:initialize"]

        listed = requests.post(
            base,
            data=b'{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"memo://x"}}',
            headers={"Content-Type": "application/json"},
            timeout=2,
        )
        assert listed.json()["result"]["method"] == "resources/read"
        assert audi_bodies == []

        got = requests.get(base, timeout=2)
        assert got.status_code == 200
        assert got.content == b"events"

        call = requests.post(
            base,
            data=json.dumps(_call(4, arguments={"city": "Paris", "password": "SUPERSECRETARG"})).encode(),
            headers={
                "Content-Type": "application/json",
                "X-API-Key": "tool-key",
                "Mcp-Session-Id": "from-harness",
            },
            timeout=2,
        )
        assert call.status_code == 200
        assert call.json()["result"]["content"][0]["text"] == "ok"
        assert call.headers["Mcp-Session-Id"] == "sess-1"
        assert order[:5] == [
            "tool:initialize",
            "tool:resources/read",
            "log_decision",
            "tool:tools/call",
            "log_outcome",
        ]
        assert audi_keys == ["audifact-test-key", "audifact-test-key"]
        assert "audifact-test-key" not in tool_keys
        assert tool_keys[-1] == "tool-key"
        assert tool_sessions[-1] == "from-harness"
        decision = json.loads(audi_bodies[0])
        assert decision["params"]["name"] == "log_decision"
        arguments = decision["params"]["arguments"]
        assert arguments["agent_name"] == "audifact-runtime"
        assert "agent_private_key_b64" not in arguments
        assert "signature" not in arguments
        assert arguments["context_json"]["tool_call_sha256"] == tool_call_sha256(
            "weather",
            {"city": "Paris", "password": "SUPERSECRETARG"},
        )
        blob = audi_bodies[0].decode() + audi_bodies[1].decode()
        assert "SUPERSECRETARG" not in blob
        outcome = json.loads(audi_bodies[1])["params"]["arguments"]
        assert outcome["decision_event_hash"] == _hash(audi_bodies[0])
        assert outcome["outcome_value"] == 1.0
        forwarded = json.loads(tool_bodies[-1])
        assert forwarded["params"]["arguments"]["password"] == "SUPERSECRETARG"

        audi_httpd.reject = True  # type: ignore[attr-defined]
        before = len(tool_bodies)
        blocked = requests.post(
            base,
            data=json.dumps(
                _call(8, arguments={"password": "SUPERSECRETARG"})
            ).encode(),
            headers={"Content-Type": "application/json", "X-API-Key": "tool-key"},
            timeout=2,
        )
        assert blocked.status_code == 200
        assert "rejected" in blocked.json()["error"]["message"]
        assert "SUPERSECRETARG" not in blocked.text
        assert len(tool_bodies) == before

        bad = requests.post(base, data=b"not-json", headers={"Content-Type": "application/json"}, timeout=2)
        assert bad.status_code == 400
        assert "not JSON" in bad.text
        assert len(tool_bodies) == before

        tool_httpd.sse = True  # type: ignore[attr-defined]
        audi_httpd.reject = False  # type: ignore[attr-defined]
        sse = requests.post(
            base,
            data=json.dumps(_call(9, name="stream")).encode(),
            headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
            timeout=2,
        )
        assert sse.status_code == 200
        assert sse.json()["result"]["content"][0]["text"] == "sse"
        assert "text/event-stream" not in sse.headers.get("Content-Type", "")
    finally:
        proxy.shutdown()
        tool_httpd.shutdown()
        audi_httpd.shutdown()
        proxy.server_close()
        tool_httpd.server_close()
        audi_httpd.server_close()


MIDCALL_SCRIPT = r"""
import os
import sys

sys.path.insert(0, os.environ["RUNTIME_SRC"])
from audifact_runtime.framing import read_message, write_message

log_path = os.environ["CALL_LOG"]


def log(line):
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")


while True:
    msg = read_message(sys.stdin.buffer)
    if msg is None:
        break
    if not isinstance(msg, dict):
        continue
    if msg.get("method") == "tools/call":
        log("call")
        write_message(
            sys.stdout.buffer,
            {"jsonrpc": "2.0", "id": "roots-1", "method": "roots/list"},
        )
        answer = read_message(sys.stdin.buffer)
        if not isinstance(answer, dict):
            log("no-answer")
            break
        log("answer:" + str(answer.get("id")))
        log("has_method:" + str("method" in answer))
        write_message(
            sys.stdout.buffer,
            {
                "jsonrpc": "2.0",
                "id": msg["id"],
                "result": {"content": [{"type": "text", "text": "ok"}]},
            },
        )
        continue
    if "id" not in msg:
        continue
    write_message(
        sys.stdout.buffer,
        {"jsonrpc": "2.0", "id": msg["id"], "result": {"method": msg.get("method")}},
    )
"""


def test_stdio_midcall_roots_list_is_answered_before_the_tool_reply(tmp_path):
    script = tmp_path / "server.py"
    script.write_text(MIDCALL_SCRIPT)
    log = tmp_path / "calls.log"
    ledger = FakeLedger()
    parent_in_r, parent_in_w = os.pipe()
    parent_out_r, parent_out_w = os.pipe()
    env = os.environ.copy()
    env["RUNTIME_SRC"] = str(SRC)
    env["CALL_LOG"] = str(log)
    thread = threading.Thread(
        target=serve_stdio,
        args=([sys.executable, str(script)], ledger, 2.0),
        kwargs={
            "stdin": os.fdopen(parent_in_r, "rb", buffering=0),
            "stdout": os.fdopen(parent_out_w, "wb", buffering=0),
            "env": env,
        },
        daemon=True,
    )
    thread.start()
    writer = os.fdopen(parent_in_w, "wb", buffering=0)
    reader = os.fdopen(parent_out_r, "rb", buffering=0)
    try:
        write_message(writer, _call(4, arguments={"city": "Paris"}))
        question = _read_frame(reader)
        assert question["method"] == "roots/list"
        assert question["id"] == "roots-1"
        write_message(
            writer,
            {"jsonrpc": "2.0", "id": "roots-1", "result": {"roots": []}},
        )
        tool = _read_frame(reader)
        assert tool["id"] == 4
        assert tool["result"]["content"][0]["text"] == "ok"
        assert "method" not in tool
        assert ledger.outcomes[0]["result_sha256"] == result_sha256(tool)
    finally:
        writer.close()
        thread.join(timeout=3)
        reader.close()
    assert not thread.is_alive()
    assert log.read_text(encoding="utf-8").splitlines() == [
        "call",
        "answer:roots-1",
        "has_method:False",
    ]
    assert ledger.order == ["decision", "outcome"]
    assert len(ledger.decisions) == 1
    assert len(ledger.outcomes) == 1
    assert ledger.outcomes[0]["success"] is True


def _write_chunk(handler, data: bytes) -> None:
    handler.connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    handler.wfile.write(f"{len(data):x}\r\n".encode("ascii"))
    if data:
        handler.wfile.write(data)
    handler.wfile.write(b"\r\n")
    handler.wfile.flush()


def test_http_sse_midcall_forwards_events_and_the_answer():
    state = {
        "runs": [],
        "log": [],
        "answers": [],
        "got_answer": threading.Event(),
    }

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length)
            message = json.loads(body)
            if "method" not in message:
                state["answers"].append(message)
                state["got_answer"].set()
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            if message["method"] != "tools/call":
                payload = json.dumps(
                    {"jsonrpc": "2.0", "id": message["id"], "result": {"method": message["method"]}}
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            state["runs"].append(message["params"]["name"])
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Transfer-Encoding", "chunked")
            self.send_header("Mcp-Session-Id", "sess-mid")
            self.end_headers()

            def event(obj):
                _write_chunk(self, b"data: " + json.dumps(obj, separators=(",", ":")).encode() + b"\n\n")

            event({"jsonrpc": "2.0", "method": "notifications/progress", "params": {"note": "start"}})
            event({"jsonrpc": "2.0", "id": "roots-1", "method": "roots/list"})
            if state["got_answer"].wait(3):
                answer = state["answers"][-1]
                state["log"].append("answer:" + str(answer.get("id")))
                state["log"].append("has_method:" + str("method" in answer))
            else:
                state["log"].append("no-answer")
            event(
                {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "result": {"content": [{"type": "text", "text": "ok"}]},
                }
            )
            try:
                _write_chunk(self, b"")
            except OSError:
                return

        def log_message(self, fmt, *args):
            return None

    tool_httpd = ThreadingHTTPServer(("127.0.0.1", 0), ToolHandler)
    tool_httpd.daemon_threads = True
    tool_thread = threading.Thread(target=tool_httpd.serve_forever, daemon=True)
    tool_thread.start()
    ledger = FakeLedger()
    proxy = serve_http(
        "127.0.0.1",
        0,
        f"http://127.0.0.1:{tool_httpd.server_address[1]}/mcp",
        ledger,
        2.0,
    )
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()
    base = f"http://127.0.0.1:{proxy.server_address[1]}/mcp"
    events = []
    posted = False
    try:
        with requests.post(
            base,
            data=json.dumps(_call(4, arguments={"city": "Paris"})).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "Mcp-Session-Id": "from-harness",
            },
            stream=True,
            timeout=5,
        ) as resp:
            assert resp.status_code == 200
            assert "text/event-stream" in resp.headers.get("Content-Type", "")
            assert resp.headers.get("Mcp-Session-Id") == "sess-mid"
            for line in resp.iter_lines(decode_unicode=True):
                if not line or not str(line).startswith("data:"):
                    continue
                event = json.loads(str(line)[5:].strip())
                events.append(event)
                if event.get("method") == "roots/list" and not posted:
                    answer = requests.post(
                        base,
                        data=json.dumps(
                            {"jsonrpc": "2.0", "id": "roots-1", "result": {"roots": []}}
                        ).encode(),
                        headers={
                            "Content-Type": "application/json",
                            "Mcp-Session-Id": "sess-mid",
                        },
                        timeout=2,
                    )
                    assert answer.status_code == 202
                    posted = True
    finally:
        proxy.shutdown()
        tool_httpd.shutdown()
        proxy.server_close()
        tool_httpd.server_close()
    assert posted
    assert [item.get("method") for item in events[:2]] == [
        "notifications/progress",
        "roots/list",
    ]
    assert events[0]["params"]["note"] == "start"
    assert events[2]["id"] == 4
    assert events[2]["result"]["content"][0]["text"] == "ok"
    assert "method" not in events[2]
    assert len(events) == 3
    assert state["log"] == ["answer:roots-1", "has_method:False"]
    assert state["runs"] == ["weather"]
    assert state["answers"][0]["id"] == "roots-1"
    assert "method" not in state["answers"][0]
    assert ledger.order == ["decision", "outcome"]
    assert len(ledger.decisions) == 1
    assert len(ledger.outcomes) == 1
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(events[2])
    assert ledger.outcomes[0]["result_sha256"] != result_sha256(events[0])


def test_overlapping_http_calls_keep_the_flusher_paused(tmp_path):
    store = PendingStore(tmp_path / "pending.sqlite")
    saved = PendingOutcome(
        decision_event_hash="ab" * 32,
        result_sha256="cd" * 32,
        success=True,
        tool_name="weather",
        recorded_at="2026-01-01T00:00:00Z",
        request_id="old",
    )
    assert store.add(saved, now=datetime.now(timezone.utc) - timedelta(hours=1))
    flush_ledger = ScriptedLedger()
    flusher = PendingFlusher(store, flush_ledger, timeout=2, interval=0.05)
    entered = {"n": 0}
    both = threading.Event()
    release = [threading.Event(), threading.Event()]
    runs = []
    state_lock = threading.Lock()

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            body = self.rfile.read(int(self.headers["Content-Length"]))
            message = json.loads(body)
            with state_lock:
                index = entered["n"]
                entered["n"] += 1
                runs.append(message["params"]["name"])
                if entered["n"] == 2:
                    both.set()
            assert release[index].wait(5)
            payload = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "result": {"content": [{"type": "text", "text": "ok"}]},
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, fmt, *args):
            return None

    tool_httpd = ThreadingHTTPServer(("127.0.0.1", 0), ToolHandler)
    tool_httpd.daemon_threads = True
    tool_thread = threading.Thread(target=tool_httpd.serve_forever, daemon=True)
    tool_thread.start()
    ledger = FakeLedger()
    proxy = serve_http(
        "127.0.0.1",
        0,
        f"http://127.0.0.1:{tool_httpd.server_address[1]}/mcp",
        ledger,
        2.0,
        pending=store,
        flusher=flusher,
    )
    proxy_thread = threading.Thread(target=proxy.serve_forever, daemon=True)
    proxy_thread.start()
    base = f"http://127.0.0.1:{proxy.server_address[1]}/mcp"
    results = []

    def post(req_id):
        resp = requests.post(
            base,
            data=json.dumps(_call(req_id, arguments={"city": "Paris"})).encode(),
            headers={"Content-Type": "application/json"},
            timeout=5,
        )
        results.append((req_id, resp.status_code, resp.json()))

    callers = [
        threading.Thread(target=post, args=(1,)),
        threading.Thread(target=post, args=(2,)),
    ]
    for caller in callers:
        caller.start()
    try:
        assert both.wait(3)
        flusher.start()
        time.sleep(0.2)
        assert flusher.paused
        assert flush_ledger.outcome_calls == 0
        assert flush_ledger.decisions == []
        release[0].set()
        deadline = time.monotonic() + 3
        while len(results) < 1 and time.monotonic() < deadline:
            time.sleep(0.02)
        assert len(results) == 1
        time.sleep(0.35)
        assert flusher.paused
        assert flush_ledger.outcome_calls == 0
        assert len(results) == 1
        release[1].set()
        for caller in callers:
            caller.join(3)
        assert len(results) == 2
        assert not flusher.paused
        deadline = time.monotonic() + 2
        while flush_ledger.outcome_calls < 1 and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        release[0].set()
        release[1].set()
        flusher.stop()
        proxy.shutdown()
        tool_httpd.shutdown()
        proxy.server_close()
        tool_httpd.server_close()
    assert not flusher.paused
    assert flush_ledger.outcome_calls == 1
    assert flush_ledger.decisions == []
    assert flush_ledger.outcomes[0]["decision_event_hash"] == saved.decision_event_hash
    assert store.entries() == []
    assert runs == ["weather", "weather"]
    assert len(ledger.decisions) == 2
    assert len(ledger.outcomes) == 2
    assert {item[0] for item in results} == {1, 2}
    assert all(item[1] == 200 for item in results)
    hashes = {item["result_sha256"] for item in ledger.outcomes}
    assert hashes == {
        result_sha256(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"content": [{"type": "text", "text": "ok"}]},
            }
        )
        for req_id in (1, 2)
    }


def _hash(body: bytes) -> str:
    import hashlib

    return hashlib.sha256(body).hexdigest()


def _call(req_id, arguments=None, name="weather", password=None):
    if arguments is None:
        arguments = {}
    if password is not None:
        arguments = {"password": password}
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": name, "arguments": arguments},
    }


def ledger_hash():
    return "ab" * 32


def _read_frame(stream):
    found = []

    def target():
        found.append(read_message(stream))

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(3)
    if thread.is_alive():
        raise AssertionError("timed out waiting for an MCP frame")
    return found[0]


@contextlib.contextmanager
def _proxied_tool(handler, flusher=None, ledger=None):
    tool_httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    tool_httpd.daemon_threads = True
    threading.Thread(target=tool_httpd.serve_forever, daemon=True).start()
    if ledger is None:
        ledger = FakeLedger()
    proxy = serve_http(
        "127.0.0.1",
        0,
        f"http://127.0.0.1:{tool_httpd.server_address[1]}/mcp",
        ledger,
        2.0,
        flusher=flusher,
    )
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{proxy.server_address[1]}/mcp"
    try:
        yield ledger, base
    finally:
        proxy.shutdown()
        tool_httpd.shutdown()
        proxy.server_close()
        tool_httpd.server_close()


def _begin_sse(handler):
    handler.send_response(200)
    handler.send_header("Content-Type", "text/event-stream")
    handler.send_header("Cache-Control", "no-cache")
    handler.send_header("Transfer-Encoding", "chunked")
    handler.end_headers()


def _read_request(handler):
    length = int(handler.headers.get("Content-Length", "0"))
    return json.loads(handler.rfile.read(length))


def test_http_sse_joins_a_tool_reply_split_across_data_lines():
    runs = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            runs.append(message["params"]["name"])
            _begin_sse(self)
            # Two TCP chunks, and no blank line. The event ends with the stream.
            _write_chunk(self, b'data: {"jsonrpc":"2.0","id":4,"result":\n')
            _write_chunk(self, b'data: {"content":[{"type":"text","text":"split"}]}}\n')
            _write_chunk(self, b"")

        def log_message(self, fmt, *args):
            return None

    with _proxied_tool(ToolHandler) as (ledger, base):
        reply = requests.post(
            base,
            data=json.dumps(_call(4, arguments={"city": "Paris"})).encode(),
            headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
            timeout=5,
        )
    assert reply.status_code == 200
    assert "text/event-stream" not in reply.headers.get("Content-Type", "")
    body = reply.json()
    assert body["id"] == 4
    assert body["result"]["content"][0]["text"] == "split"
    assert runs == ["weather"]
    assert ledger.order == ["decision", "outcome"]
    assert len(ledger.decisions) == 1
    assert len(ledger.outcomes) == 1
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(body)


def test_http_sse_split_request_reaches_the_harness():
    state = {"runs": [], "log": [], "answers": [], "got_answer": threading.Event()}

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            if "method" not in message:
                state["answers"].append(message)
                state["got_answer"].set()
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            state["runs"].append(message["params"]["name"])
            _begin_sse(self)
            _write_chunk(self, b'data: {"jsonrpc":"2.0","method":"notifications/progress",\n')
            _write_chunk(self, b'data: "params":{"note":"start"}}\n')
            _write_chunk(self, b"\n")
            _write_chunk(self, b'data: {"jsonrpc":"2.0","id":"roots-1",\n')
            _write_chunk(self, b'data: "method":"roots/list"}\n')
            _write_chunk(self, b"\n")
            if state["got_answer"].wait(3):
                answer = state["answers"][-1]
                state["log"].append("answer:" + str(answer.get("id")))
                state["log"].append("has_method:" + str("method" in answer))
            else:
                state["log"].append("no-answer")
            done = {
                "jsonrpc": "2.0",
                "id": message["id"],
                "result": {"content": [{"type": "text", "text": "ok"}]},
            }
            _write_chunk(self, b"data: " + json.dumps(done, separators=(",", ":")).encode() + b"\n\n")
            _write_chunk(self, b"")

        def log_message(self, fmt, *args):
            return None

    events = []
    posted = False
    with _proxied_tool(ToolHandler) as (ledger, base):
        with requests.post(
            base,
            data=json.dumps(_call(4, arguments={"city": "Paris"})).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            stream=True,
            timeout=5,
        ) as resp:
            assert "text/event-stream" in resp.headers.get("Content-Type", "")
            for line in resp.iter_lines(decode_unicode=True):
                if not line or not str(line).startswith("data:"):
                    continue
                event = json.loads(str(line)[5:].strip())
                events.append(event)
                if event.get("method") == "roots/list" and not posted:
                    answer = requests.post(
                        base,
                        data=json.dumps(
                            {"jsonrpc": "2.0", "id": "roots-1", "result": {"roots": []}}
                        ).encode(),
                        headers={"Content-Type": "application/json"},
                        timeout=2,
                    )
                    assert answer.status_code == 202
                    posted = True
    assert posted
    assert events[0]["method"] == "notifications/progress"
    assert events[0]["params"]["note"] == "start"
    assert events[1] == {"jsonrpc": "2.0", "id": "roots-1", "method": "roots/list"}
    assert events[2]["id"] == 4
    assert events[2]["result"]["content"][0]["text"] == "ok"
    assert state["log"] == ["answer:roots-1", "has_method:False"]
    assert state["runs"] == ["weather"]
    assert ledger.order == ["decision", "outcome"]
    assert len(ledger.outcomes) == 1
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(events[2])


def test_http_sse_array_tool_reply_is_recorded(capsys):
    runs = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            runs.append(message["params"]["name"])
            reply = {
                "jsonrpc": "2.0",
                "id": message["id"],
                "result": {"content": [{"type": "text", "text": "array"}]},
            }
            raw = json.dumps(["SUPERSECRETITEM", reply], separators=(",", ":")).encode()
            _begin_sse(self)
            _write_chunk(self, b"data: " + raw + b"\n\n")
            _write_chunk(self, b"")

        def log_message(self, fmt, *args):
            return None

    with _proxied_tool(ToolHandler) as (ledger, base):
        response = requests.post(
            base,
            data=json.dumps(_call(4, arguments={"city": "Paris"})).encode(),
            headers={"Content-Type": "application/json", "Accept": "application/json, text/event-stream"},
            timeout=5,
        )
    logged = capsys.readouterr().err
    assert response.status_code == 200
    assert "text/event-stream" not in response.headers.get("Content-Type", "")
    body = response.json()
    assert body["result"]["content"][0]["text"] == "array"
    assert "SUPERSECRETITEM" not in response.text
    assert "SUPERSECRETITEM" not in logged
    assert "an SSE array item was ignored." in logged
    assert runs == ["weather"]
    assert ledger.order == ["decision", "outcome"]
    assert len(ledger.outcomes) == 1
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(body)


def test_http_sse_array_requests_reach_the_harness():
    state = {"runs": [], "log": [], "answers": [], "got_answer": threading.Event()}

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            if "method" not in message:
                state["answers"].append(message)
                state["got_answer"].set()
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            state["runs"].append(message["params"]["name"])
            batch = [
                {"jsonrpc": "2.0", "method": "notifications/progress", "params": {"note": "start"}},
                {"jsonrpc": "2.0", "id": "roots-1", "method": "roots/list"},
            ]
            _begin_sse(self)
            _write_chunk(
                self,
                b"data: " + json.dumps(batch, separators=(",", ":")).encode() + b"\n\n",
            )
            if state["got_answer"].wait(3):
                answer = state["answers"][-1]
                state["log"].append("answer:" + str(answer.get("id")))
            else:
                state["log"].append("no-answer")
            done = {
                "jsonrpc": "2.0",
                "id": message["id"],
                "result": {"content": [{"type": "text", "text": "ok"}]},
            }
            _write_chunk(self, b"data: " + json.dumps(done, separators=(",", ":")).encode() + b"\n\n")
            _write_chunk(self, b"")

        def log_message(self, fmt, *args):
            return None

    events = []
    posted = False
    with _proxied_tool(ToolHandler) as (ledger, base):
        with requests.post(
            base,
            data=json.dumps(_call(4, arguments={"city": "Paris"})).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            stream=True,
            timeout=5,
        ) as resp:
            for line in resp.iter_lines(decode_unicode=True):
                if not line or not str(line).startswith("data:"):
                    continue
                event = json.loads(str(line)[5:].strip())
                events.append(event)
                if event.get("method") == "roots/list" and not posted:
                    answer = requests.post(
                        base,
                        data=json.dumps(
                            {"jsonrpc": "2.0", "id": "roots-1", "result": {"roots": []}}
                        ).encode(),
                        headers={"Content-Type": "application/json"},
                        timeout=2,
                    )
                    assert answer.status_code == 202
                    posted = True
    assert posted
    assert events[0]["method"] == "notifications/progress"
    assert events[0]["params"]["note"] == "start"
    assert events[1]["method"] == "roots/list"
    assert events[1]["id"] == "roots-1"
    assert events[2]["result"]["content"][0]["text"] == "ok"
    assert state["log"] == ["answer:roots-1"]
    assert state["runs"] == ["weather"]
    assert ledger.order == ["decision", "outcome"]
    assert len(ledger.outcomes) == 1
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(events[2])
    assert ledger.outcomes[0]["result_sha256"] != result_sha256(events[0])
    assert ledger.outcomes[0]["result_sha256"] != result_sha256(events[1])


def test_http_sse_unreadable_event_is_logged_and_skipped(capsys):
    runs = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            runs.append(message["params"]["name"])
            _begin_sse(self)
            if message["id"] == 4:
                _write_chunk(self, b'data: "SUPERSECRETSTRING"\n\n')
                _write_chunk(self, b'data: {"broken":"SUPERSECRETSSE"\n\n')
                ok = {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "result": {"content": [{"type": "text", "text": "ok"}]},
                }
                _write_chunk(
                    self,
                    b"data: " + json.dumps(ok, separators=(",", ":")).encode() + b"\n\n",
                )
            else:
                _write_chunk(self, b'data: {"broken":"SUPERSECRETSSE"\n\n')
            _write_chunk(self, b"")

        def log_message(self, fmt, *args):
            return None

    with _proxied_tool(ToolHandler) as (ledger, base):
        kept = requests.post(
            base,
            data=json.dumps(_call(4, arguments={"city": "Paris"})).encode(),
            headers={"Content-Type": "application/json"},
            timeout=5,
        )
        missed = requests.post(
            base,
            data=json.dumps(_call(5, arguments={"city": "Paris"})).encode(),
            headers={"Content-Type": "application/json"},
            timeout=5,
        )
    logged = capsys.readouterr().err
    assert kept.status_code == 200
    assert kept.json()["result"]["content"][0]["text"] == "ok"
    assert missed.status_code == 200
    assert missed.json()["error"]["message"] == "The tool failed."
    assert logged.count("an SSE event was skipped.") == 3
    assert "SUPERSECRETSTRING" not in logged
    assert "SUPERSECRETSSE" not in logged
    assert runs == ["weather", "weather"]
    assert ledger.order == ["decision", "outcome", "decision", "outcome"]
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(kept.json())
    assert ledger.outcomes[1]["success"] is False
    assert ledger.outcomes[1]["result_sha256"] == result_sha256(
        {"error_type": "ToolServerError"}
    )


def _sse_bytes(obj):
    return b"data: " + json.dumps(obj, separators=(",", ":")).encode() + b"\n\n"


def _collect_sse(resp):
    events = []
    lines = []
    for line in resp.iter_lines(decode_unicode=True):
        lines.append("" if line is None else str(line))
        if not line or not str(line).startswith("data:"):
            continue
        events.append(json.loads(str(line)[5:].strip()))
    return events, "\n".join(lines)


def _end_chunk(handler):
    try:
        _write_chunk(handler, b"")
    except OSError:
        return


@contextlib.contextmanager
def _stdio_session(script_text, tmp_path):
    script = tmp_path / "server.py"
    script.write_text(script_text)
    log = tmp_path / "calls.log"
    ledger = FakeLedger()
    parent_in_r, parent_in_w = os.pipe()
    parent_out_r, parent_out_w = os.pipe()
    env = os.environ.copy()
    env["RUNTIME_SRC"] = str(SRC)
    env["CALL_LOG"] = str(log)
    thread = threading.Thread(
        target=serve_stdio,
        args=([sys.executable, str(script)], ledger, 2.0),
        kwargs={
            "stdin": os.fdopen(parent_in_r, "rb", buffering=0),
            "stdout": os.fdopen(parent_out_w, "wb", buffering=0),
            "env": env,
        },
        daemon=True,
    )
    thread.start()
    writer = os.fdopen(parent_in_w, "wb", buffering=0)
    reader = os.fdopen(parent_out_r, "rb", buffering=0)
    try:
        yield ledger, log, writer, reader
    finally:
        writer.close()
        thread.join(timeout=3)
        reader.close()
        if thread.is_alive():
            raise AssertionError("stdio proxy did not exit")


PING_MIDCALL_SCRIPT = r"""
import os
import sys

sys.path.insert(0, os.environ["RUNTIME_SRC"])
from audifact_runtime.framing import read_message, write_message

log_path = os.environ["CALL_LOG"]


def log(line):
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")


while True:
    msg = read_message(sys.stdin.buffer)
    if msg is None:
        break
    if not isinstance(msg, dict) or msg.get("method") != "tools/call":
        continue
    log("call:" + str(msg.get("id")))
    write_message(
        sys.stdout.buffer,
        {"jsonrpc": "2.0", "id": "roots-1", "method": "roots/list"},
    )
    while True:
        incoming = read_message(sys.stdin.buffer)
        if not isinstance(incoming, dict):
            log("no-answer")
            break
        if incoming.get("method") == "ping":
            log("ping:" + str(incoming.get("id")))
            write_message(
                sys.stdout.buffer,
                {"jsonrpc": "2.0", "id": incoming["id"], "result": {}},
            )
            continue
        if incoming.get("id") == "roots-1" and "method" not in incoming:
            log("answer:roots-1")
            log("has_method:False")
            break
        log("unexpected:" + str(incoming.get("method")))
        break
    write_message(
        sys.stdout.buffer,
        {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"content": [{"type": "text", "text": "ok"}]},
        },
    )
"""


def test_stdio_ping_during_call_is_answered_before_the_tool_reply(tmp_path):
    with _stdio_session(PING_MIDCALL_SCRIPT, tmp_path) as (ledger, log, writer, reader):
        write_message(writer, _call(4, arguments={"city": "Paris"}))
        question = _read_frame(reader)
        assert question["method"] == "roots/list"
        assert question["id"] == "roots-1"
        write_message(writer, {"jsonrpc": "2.0", "id": 7, "method": "ping"})
        pong = _read_frame(reader)
        assert pong["id"] == 7
        assert pong["result"] == {}
        assert "method" not in pong
        write_message(
            writer,
            {"jsonrpc": "2.0", "id": "roots-1", "result": {"roots": []}},
        )
        tool = _read_frame(reader)
    assert tool["id"] == 4
    assert tool["result"]["content"][0]["text"] == "ok"
    assert "method" not in tool
    assert log.read_text(encoding="utf-8").splitlines() == [
        "call:4",
        "ping:7",
        "answer:roots-1",
        "has_method:False",
    ]
    assert ledger.order == ["decision", "outcome"]
    assert len(ledger.decisions) == 1
    assert len(ledger.outcomes) == 1
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(tool)


SECOND_CALL_SCRIPT = r"""
import os
import sys

sys.path.insert(0, os.environ["RUNTIME_SRC"])
from audifact_runtime.framing import read_message, write_message

log_path = os.environ["CALL_LOG"]


def log(line):
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def reply(msg, text):
    write_message(
        sys.stdout.buffer,
        {
            "jsonrpc": "2.0",
            "id": msg["id"],
            "result": {"content": [{"type": "text", "text": text}]},
        },
    )


while True:
    msg = read_message(sys.stdin.buffer)
    if msg is None:
        break
    if not isinstance(msg, dict) or msg.get("method") != "tools/call":
        continue
    if msg.get("id") != 4:
        log("call:" + str(msg.get("id")))
        reply(msg, "second")
        continue
    log("call:4")
    write_message(
        sys.stdout.buffer,
        {"jsonrpc": "2.0", "id": "roots-1", "method": "roots/list"},
    )
    incoming = read_message(sys.stdin.buffer)
    if isinstance(incoming, dict) and incoming.get("method") == "tools/call":
        log("early:" + str(incoming.get("id")))
    elif (
        isinstance(incoming, dict)
        and incoming.get("id") == "roots-1"
        and "method" not in incoming
    ):
        log("answer:roots-1")
    else:
        log("unexpected")
    reply(msg, "first")
"""


def test_stdio_second_tools_call_waits_until_the_first_returns(tmp_path):
    with _stdio_session(SECOND_CALL_SCRIPT, tmp_path) as (ledger, log, writer, reader):
        write_message(writer, _call(4, arguments={"city": "Paris"}))
        question = _read_frame(reader)
        assert question["method"] == "roots/list"
        write_message(writer, _call(8, name="later", arguments={"city": "Lyon"}))
        write_message(
            writer,
            {"jsonrpc": "2.0", "id": "roots-1", "result": {"roots": []}},
        )
        first = _read_frame(reader)
        second = _read_frame(reader)
    assert first["id"] == 4
    assert first["result"]["content"][0]["text"] == "first"
    assert "method" not in first
    assert second["id"] == 8
    assert second["result"]["content"][0]["text"] == "second"
    assert "method" not in second
    assert log.read_text(encoding="utf-8").splitlines() == [
        "call:4",
        "answer:roots-1",
        "call:8",
    ]
    assert ledger.order == ["decision", "outcome", "decision", "outcome"]
    assert len(ledger.decisions) == 2
    assert len(ledger.outcomes) == 2
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[1]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(first)
    assert ledger.outcomes[1]["result_sha256"] == result_sha256(second)


def _read_line(stream):
    found = []

    def target():
        found.append(stream.readline())

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(3)
    if thread.is_alive():
        raise AssertionError("timed out waiting for a stdio line")
    return found[0]


LINE_SERVER_SCRIPT = r"""
import json
import os
import sys

log_path = os.environ["CALL_LOG"]


def log(line):
    with open(log_path, "a", encoding="utf-8") as handle:
        handle.write(line + "\n")


def read_line():
    line = sys.stdin.buffer.readline()
    if line == b"":
        return None
    text = line.decode("utf-8").rstrip("\r\n")
    log("raw:" + text)
    return json.loads(text)


def write_line(message):
    sys.stdout.buffer.write(
        json.dumps(message, separators=(",", ":")).encode("utf-8") + b"\n"
    )
    sys.stdout.buffer.flush()


while True:
    msg = read_line()
    if msg is None:
        break
    if isinstance(msg, list):
        names = [
            item.get("method")
            for item in msg
            if isinstance(item, dict)
        ]
        log("batch:" + ",".join(str(name) for name in names))
        continue
    if not isinstance(msg, dict):
        log("not-object")
        continue
    if msg.get("method") == "tools/call" and msg.get("id") == 4:
        log("call:4")
        write_line({"jsonrpc": "2.0", "id": "roots-1", "method": "roots/list"})
        while True:
            incoming = read_line()
            if incoming is None:
                log("closed")
                break
            if isinstance(incoming, list):
                names = [
                    item.get("method")
                    for item in incoming
                    if isinstance(item, dict)
                ]
                log("batch:" + ",".join(str(name) for name in names))
                continue
            if (
                isinstance(incoming, dict)
                and incoming.get("id") == "roots-1"
                and "method" not in incoming
            ):
                log("answer:roots-1")
                break
            method = incoming.get("method") if isinstance(incoming, dict) else "other"
            log("early:" + str(method))
        write_line(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "result": {"content": [{"type": "text", "text": "ok"}]},
            }
        )
        continue
    if msg.get("method") == "ping":
        log("ping:" + str(msg.get("id")))
        write_line({"jsonrpc": "2.0", "id": msg.get("id"), "result": {"pong": True}})
        continue
    if msg.get("method") == "tools/call":
        log("call:" + str(msg.get("id")))
        write_line(
            {
                "jsonrpc": "2.0",
                "id": msg.get("id"),
                "result": {"content": [{"type": "text", "text": "second"}]},
            }
        )
        continue
    if "id" in msg:
        log("method:" + str(msg.get("method")))
        write_line(
            {"jsonrpc": "2.0", "id": msg["id"], "result": {"method": msg.get("method")}}
        )
"""


def _events(log):
    return [
        line
        for line in log.read_text(encoding="utf-8").splitlines()
        if not line.startswith("raw:")
    ]


def _raw_lines(log):
    return [
        line.removeprefix("raw:")
        for line in log.read_text(encoding="utf-8").splitlines()
        if line.startswith("raw:")
    ]


def test_stdio_newline_message_is_one_json_line(tmp_path, capsys):
    with _stdio_session(LINE_SERVER_SCRIPT, tmp_path) as (_ledger, log, writer, reader):
        writer.write(b"\n")
        writer.write(b"SUPERSECRETLIN\n")
        writer.write(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
        writer.flush()
        line = _read_line(reader)
    logged = capsys.readouterr().err
    assert line.endswith(b"\n")
    assert b"\n" not in line[:-1]
    assert not line.lower().startswith(b"content-length")
    reply = json.loads(line)
    assert reply["id"] == 1
    assert reply["result"]["method"] == "initialize"
    raw = _raw_lines(log)
    assert len(raw) == 1
    assert "Content-Length" not in raw[0]
    assert json.loads(raw[0])["method"] == "initialize"
    assert "a stdio line that was not a JSON message was skipped." in logged
    assert "SUPERSECRETLIN" not in logged


def test_stdio_batch_without_tools_call_is_forwarded_during_the_call(tmp_path):
    batch = [
        {"jsonrpc": "2.0", "id": 7, "method": "ping"},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
    ]
    with _stdio_session(LINE_SERVER_SCRIPT, tmp_path) as (ledger, log, writer, reader):
        write_message(writer, _call(4, arguments={"city": "Paris"}))
        question = _read_frame(reader)
        assert question["method"] == "roots/list"
        write_message(writer, batch)
        write_message(
            writer,
            {"jsonrpc": "2.0", "id": "roots-1", "result": {"roots": []}},
        )
        tool = _read_frame(reader)
    assert tool["id"] == 4
    assert tool["result"]["content"][0]["text"] == "ok"
    assert _events(log) == ["call:4", "batch:ping,notifications/initialized", "answer:roots-1"]
    raw_batch = [line for line in _raw_lines(log) if line.startswith("[")]
    assert len(raw_batch) == 1
    assert "Content-Length" not in raw_batch[0]
    assert "\n" not in raw_batch[0]
    assert json.loads(raw_batch[0]) == batch
    assert ledger.order == ["decision", "outcome"]
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(tool)


def test_stdio_batch_with_tools_call_stays_queued_until_the_call_returns(tmp_path):
    with _stdio_session(LINE_SERVER_SCRIPT, tmp_path) as (ledger, log, writer, reader):
        write_message(writer, _call(4, arguments={"city": "Paris"}))
        question = _read_frame(reader)
        assert question["method"] == "roots/list"
        write_message(
            writer,
            [
                {"jsonrpc": "2.0", "id": 9, "method": "ping"},
                _call(8, name="later", arguments={"city": "Lyon"}),
            ],
        )
        write_message(
            writer,
            {"jsonrpc": "2.0", "id": "roots-1", "result": {"roots": []}},
        )
        first = _read_frame(reader)
        batched = _read_frame(reader)
    assert first["id"] == 4
    assert first["result"]["content"][0]["text"] == "ok"
    assert isinstance(batched, list)
    assert [item["id"] for item in batched] == [9, 8]
    assert batched[0]["result"]["pong"] is True
    assert batched[1]["result"]["content"][0]["text"] == "second"
    assert _events(log) == ["call:4", "answer:roots-1", "ping:9", "call:8"]
    assert all(not line.startswith("[") for line in _raw_lines(log))
    assert ledger.order == ["decision", "outcome", "decision", "outcome"]
    assert len(ledger.decisions) == 2
    assert len(ledger.outcomes) == 2
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[1]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(first)
    assert ledger.outcomes[1]["result_sha256"] == result_sha256(batched[1])


def test_stdio_tools_call_without_id_is_not_sent(tmp_path, capsys):
    with _stdio_session(LINE_SERVER_SCRIPT, tmp_path) as (ledger, log, writer, reader):
        writer.write(
            b'{"jsonrpc":"2.0","method":"tools/call","params":'
            b'{"name":"weather","arguments":{"password":"SUPERSECRETARG"}}}\n'
        )
        writer.write(b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}\n')
        writer.flush()
        line = _read_line(reader)
    logged = capsys.readouterr().err
    reply = json.loads(line)
    assert reply["id"] == 1
    assert reply["result"]["method"] == "initialize"
    assert [json.loads(item).get("method") for item in _raw_lines(log)] == ["initialize"]
    assert ledger.decisions == []
    assert ledger.outcomes == []
    assert 'tools/call "weather" with no id was ignored.' in logged
    assert "SUPERSECRETARG" not in logged


def test_stdio_tools_call_with_null_id_is_not_sent(tmp_path, capsys):
    with _stdio_session(LINE_SERVER_SCRIPT, tmp_path) as (ledger, log, writer, reader):
        writer.write(
            b'{"jsonrpc":"2.0","id":null,"method":"tools/call","params":'
            b'{"name":"weather","arguments":{"password":"SUPERSECRETARG"}}}\n'
        )
        writer.write(
            b'[{"jsonrpc":"2.0","id":null,"method":"tools/call","params":'
            b'{"name":"later","arguments":{"password":"SUPERSECRETARG"}}},'
            b'{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}]\n'
        )
        writer.flush()
        line = _read_line(reader)
    logged = capsys.readouterr().err
    reply = json.loads(line)
    assert isinstance(reply, list)
    assert [item["id"] for item in reply] == [1]
    assert reply[0]["result"]["method"] == "initialize"
    assert [json.loads(item).get("method") for item in _raw_lines(log)] == ["initialize"]
    assert ledger.decisions == []
    assert ledger.outcomes == []
    assert 'tools/call "weather" with no id was ignored.' in logged
    assert 'tools/call "later" with no id was ignored.' in logged
    assert "SUPERSECRETARG" not in logged


def test_http_sse_returns_when_the_tool_reply_arrives_and_records_the_outcome():
    release = threading.Event()
    holding = threading.Event()
    runs = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            runs.append(message["params"]["name"])
            reply = {
                "jsonrpc": "2.0",
                "id": message["id"],
                "result": {"content": [{"type": "text", "text": "held"}]},
            }
            _begin_sse(self)
            _write_chunk(self, _sse_bytes(reply))
            holding.set()
            release.wait(5)
            _end_chunk(self)

        def log_message(self, fmt, *args):
            return None

    class Probe:
        def __init__(self, ledger):
            self.ledger = ledger
            self.resumed = threading.Event()
            self.outcome_before_resume = False
            self._active = 0

        def pause(self):
            self._active += 1

        def resume(self):
            self.outcome_before_resume = len(self.ledger.outcomes) == 1
            if self._active > 0:
                self._active -= 1
            if self._active == 0:
                self.resumed.set()

    ledger = FakeLedger()
    probe = Probe(ledger)
    try:
        with _proxied_tool(ToolHandler, flusher=probe, ledger=ledger) as (_, base):
            started = time.monotonic()
            resp = requests.post(
                base,
                data=json.dumps(_call(4, arguments={"city": "Paris"})).encode(),
                headers={"Content-Type": "application/json"},
                timeout=2,
            )
            elapsed = time.monotonic() - started
            assert holding.wait(1)
            assert not release.is_set()
            assert elapsed < 1.5
            assert resp.status_code == 200
            assert "text/event-stream" not in resp.headers.get("Content-Type", "")
            body = resp.json()
            assert body["id"] == 4
            assert body["result"]["content"][0]["text"] == "held"
            assert probe.resumed.is_set()
            assert probe.outcome_before_resume
            assert ledger.order == ["decision", "outcome"]
            assert len(ledger.decisions) == 1
            assert len(ledger.outcomes) == 1
            assert ledger.outcomes[0]["success"] is True
            assert ledger.outcomes[0]["result_sha256"] == result_sha256(body)
            assert runs == ["weather"]
    finally:
        release.set()


def test_http_batch_keeps_the_other_reply_on_the_sse_stream():
    runs = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            if message.get("method") == "ping":
                # A freed event's address can be reused. Collect before the
                # ping reply exists so a sent-event check cannot use id().
                gc.collect()
                payload = json.dumps(
                    {"jsonrpc": "2.0", "id": message["id"], "result": {"pong": True}}
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            runs.append(message["params"]["name"])
            reply = {
                "jsonrpc": "2.0",
                "id": message["id"],
                "result": {"content": [{"type": "text", "text": message["params"]["name"]}]},
            }
            if message["params"]["name"] == "plain":
                payload = json.dumps(reply).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            _begin_sse(self)
            _write_chunk(
                self,
                _sse_bytes(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {"note": "before"},
                    }
                ),
            )
            _write_chunk(self, _sse_bytes(reply))
            _end_chunk(self)

        def log_message(self, fmt, *args):
            return None

    with _proxied_tool(ToolHandler) as (ledger, base):
        with requests.post(
            base,
            data=json.dumps(
                [
                    _call(4, arguments={"city": "Paris"}),
                    {"jsonrpc": "2.0", "id": 7, "method": "ping"},
                ]
            ).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            stream=True,
            timeout=5,
        ) as resp:
            assert resp.status_code == 200
            assert "text/event-stream" in resp.headers.get("Content-Type", "")
            events, _text = _collect_sse(resp)
        plain = requests.post(
            base,
            data=json.dumps(
                [
                    _call(5, name="plain", arguments={"city": "Paris"}),
                    {"jsonrpc": "2.0", "id": 9, "method": "ping"},
                ]
            ).encode(),
            headers={"Content-Type": "application/json"},
            timeout=5,
        )
    assert [item.get("method") for item in events if "method" in item] == [
        "notifications/progress",
    ]
    replies = [item for item in events if "method" not in item]
    assert [item["id"] for item in replies] == [4, 7]
    assert replies[0]["result"]["content"][0]["text"] == "weather"
    assert replies[1]["result"]["pong"] is True
    assert plain.status_code == 200
    assert "text/event-stream" not in plain.headers.get("Content-Type", "")
    body = plain.json()
    assert isinstance(body, list)
    assert [item["id"] for item in body] == [5, 9]
    assert body[1]["result"]["pong"] is True
    assert runs == ["weather", "plain"]
    assert ledger.order == ["decision", "outcome", "decision", "outcome"]
    assert len(ledger.decisions) == 2
    assert len(ledger.outcomes) == 2
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[1]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(replies[0])
    assert ledger.outcomes[1]["result_sha256"] == result_sha256(body[0])


def _batch_with_ping_sse(ping_mode):
    runs = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            method = message.get("method")
            if method == "tools/call":
                runs.append(message["params"]["name"])
                payload = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": message["id"],
                        "result": {"content": [{"type": "text", "text": "ok"}]},
                    }
                ).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            if method == "ping":
                reply = {
                    "jsonrpc": "2.0",
                    "id": message["id"],
                    "result": {"pong": True},
                }
                note = {
                    "jsonrpc": "2.0",
                    "method": "notifications/progress",
                    "params": {"note": "after-ping"},
                }
                _begin_sse(self)
                if ping_mode == "array":
                    _write_chunk(
                        self,
                        b"data: "
                        + json.dumps([reply, note], separators=(",", ":")).encode()
                        + b"\n\n",
                    )
                else:
                    _write_chunk(self, _sse_bytes(reply))
                    _write_chunk(self, _sse_bytes(note))
                _end_chunk(self)
                return
            secret = {
                "jsonrpc": "2.0",
                "id": "secret-9",
                "result": {"secret": "SUPERSECRETNOTE"},
            }
            note = {
                "jsonrpc": "2.0",
                "method": "notifications/progress",
                "params": {"note": "from-note"},
            }
            _begin_sse(self)
            _write_chunk(self, _sse_bytes(secret))
            _write_chunk(self, _sse_bytes(note))
            _end_chunk(self)

        def log_message(self, fmt, *args):
            return None

    return ToolHandler, runs


def _assert_matched_batch_reply(ledger, base, runs):
    with requests.post(
        base,
        data=json.dumps(
            [
                _call(4, arguments={"city": "Paris"}),
                {"jsonrpc": "2.0", "id": 7, "method": "ping"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
            ]
        ).encode(),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
        stream=True,
        timeout=5,
    ) as resp:
        assert resp.status_code == 200
        assert "text/event-stream" in resp.headers.get("Content-Type", "")
        events, text = _collect_sse(resp)
    assert "SUPERSECRETNOTE" not in text
    assert "secret-9" not in text
    notes = [
        item["params"]["note"]
        for item in events
        if item.get("method") == "notifications/progress"
    ]
    assert notes == ["after-ping", "from-note"]
    replies = [item for item in events if "method" not in item]
    assert [item["id"] for item in replies] == [4, 7]
    assert replies[0]["result"]["content"][0]["text"] == "ok"
    assert replies[1]["result"]["pong"] is True
    assert runs == ["weather"]
    assert ledger.order == ["decision", "outcome"]
    assert len(ledger.decisions) == 1
    assert len(ledger.outcomes) == 1
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(replies[0])


def test_http_batch_sse_reply_is_not_replaced_by_a_later_notification():
    handler, runs = _batch_with_ping_sse("events")
    with _proxied_tool(handler) as (ledger, base):
        _assert_matched_batch_reply(ledger, base, runs)


def test_http_batch_sse_array_reply_is_not_replaced_by_a_notification():
    handler, runs = _batch_with_ping_sse("array")
    with _proxied_tool(handler) as (ledger, base):
        _assert_matched_batch_reply(ledger, base, runs)


def _json_tool_reply(message):
    return {
        "jsonrpc": "2.0",
        "id": message["id"],
        "result": {"content": [{"type": "text", "text": "ok"}]},
    }


def _send_json(handler, payload):
    body = json.dumps(payload).encode()
    handler.send_response(200)
    handler.send_header("Content-Type", "application/json")
    handler.send_header("Content-Length", str(len(body)))
    handler.end_headers()
    handler.wfile.write(body)


class _BatchReadFailureHandler(BaseHTTPRequestHandler):
    """tools/call is plain JSON. ping's SSE stream has no matching reply."""

    protocol_version = "HTTP/1.1"
    runs = []

    def do_POST(self):  # noqa: N802
        message = _read_request(self)
        if message.get("method") == "tools/call":
            type(self).runs.append(message["params"]["name"])
            _send_json(self, _json_tool_reply(message))
            return
        _begin_sse(self)
        if message.get("id") == 7:
            _write_chunk(
                self,
                _sse_bytes(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {"note": "beside"},
                    }
                ),
            )
        _write_chunk(
            self,
            _sse_bytes(
                {
                    "jsonrpc": "2.0",
                    "id": "other",
                    "result": {"secret": "SUPERSECRETBODY"},
                }
            ),
        )
        _end_chunk(self)

    def log_message(self, fmt, *args):
        return None


def test_http_batch_keeps_the_tool_reply_when_another_sse_read_fails(capsys):
    _BatchReadFailureHandler.runs = []
    with _proxied_tool(_BatchReadFailureHandler) as (ledger, base):
        with requests.post(
            base,
            data=json.dumps(
                [
                    _call(4, arguments={"city": "Paris"}),
                    {"jsonrpc": "2.0", "id": 7, "method": "ping"},
                ]
            ).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            stream=True,
            timeout=5,
        ) as resp:
            assert resp.status_code == 200
            assert "text/event-stream" in resp.headers.get("Content-Type", "")
            events, text = _collect_sse(resp)
        plain = requests.post(
            base,
            data=json.dumps(
                [
                    _call(5, arguments={"city": "Paris"}),
                    {"jsonrpc": "2.0", "id": 8, "method": "ping"},
                ]
            ).encode(),
            headers={"Content-Type": "application/json"},
            timeout=5,
        )
    logged = capsys.readouterr().err
    assert "SUPERSECRETBODY" not in text
    assert "SUPERSECRETBODY" not in plain.text
    assert "SUPERSECRETBODY" not in logged
    assert logged.count("an SSE reply was not read.") == 2
    notes = [
        item["params"]["note"]
        for item in events
        if item.get("method") == "notifications/progress"
    ]
    assert notes == ["beside"]
    replies = [item for item in events if "method" not in item]
    assert [item["id"] for item in replies] == [4, 7]
    assert replies[0]["result"]["content"][0]["text"] == "ok"
    assert replies[1]["error"]["code"] == -32000
    assert replies[1]["error"]["message"] == (
        "The tool server returned a response that is not JSON."
    )
    assert "other" not in text
    assert plain.status_code == 200
    assert "text/event-stream" not in plain.headers.get("Content-Type", "")
    body = plain.json()
    assert isinstance(body, list)
    assert [item["id"] for item in body] == [5, 8]
    assert body[0]["result"]["content"][0]["text"] == "ok"
    assert body[1]["error"]["message"] == (
        "The tool server returned a response that is not JSON."
    )
    assert _BatchReadFailureHandler.runs == ["weather", "weather"]
    assert ledger.order == ["decision", "outcome", "decision", "outcome"]
    assert len(ledger.outcomes) == 2
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[1]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(replies[0])
    assert ledger.outcomes[1]["result_sha256"] == result_sha256(body[0])


def test_http_tools_call_without_id_is_not_sent(capsys):
    seen = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            seen.append(message.get("params", {}).get("name"))
            _send_json(self, _json_tool_reply(message))

        def log_message(self, fmt, *args):
            return None

    no_id = {
        "jsonrpc": "2.0",
        "method": "tools/call",
        "params": {"name": "secret", "arguments": {"password": "SUPERSECRETARG"}},
    }
    with _proxied_tool(ToolHandler) as (ledger, base):
        solo = requests.post(
            base,
            data=json.dumps(no_id).encode(),
            headers={"Content-Type": "application/json"},
            timeout=5,
        )
        batched = requests.post(
            base,
            data=json.dumps(
                [_call(4, arguments={"city": "Paris"}), no_id]
            ).encode(),
            headers={"Content-Type": "application/json"},
            timeout=5,
        )
    logged = capsys.readouterr().err
    assert solo.status_code == 202
    assert solo.content == b""
    assert batched.status_code == 200
    body = batched.json()
    assert isinstance(body, list)
    assert [item["id"] for item in body] == [4]
    assert body[0]["result"]["content"][0]["text"] == "ok"
    assert seen == ["weather"]
    assert ledger.order == ["decision", "outcome"]
    assert len(ledger.decisions) == 1
    assert len(ledger.outcomes) == 1
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(body[0])
    assert logged.count('tools/call "secret" with no id was ignored.') == 2
    assert "SUPERSECRETARG" not in logged


def test_http_tools_call_with_null_id_is_not_sent(capsys):
    seen = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            seen.append(message.get("id"))
            _send_json(self, _json_tool_reply(message))

        def log_message(self, fmt, *args):
            return None

    null_id = {
        "jsonrpc": "2.0",
        "id": None,
        "method": "tools/call",
        "params": {"name": "secret", "arguments": {"password": "SUPERSECRETARG"}},
    }
    with _proxied_tool(ToolHandler) as (ledger, base):
        solo = requests.post(
            base,
            data=json.dumps(null_id).encode(),
            headers={"Content-Type": "application/json"},
            timeout=5,
        )
        batched = requests.post(
            base,
            data=json.dumps([_call(4, arguments={"city": "Paris"}), null_id]).encode(),
            headers={"Content-Type": "application/json"},
            timeout=5,
        )
        zero = requests.post(
            base,
            data=json.dumps(_call(0, arguments={"city": "Paris"})).encode(),
            headers={"Content-Type": "application/json"},
            timeout=5,
        )
    logged = capsys.readouterr().err
    assert solo.status_code == 202
    assert solo.content == b""
    assert batched.status_code == 200
    body = batched.json()
    assert [item["id"] for item in body] == [4]
    assert zero.status_code == 200
    assert zero.json()["id"] == 0
    assert seen == [4, 0]
    assert ledger.order == ["decision", "outcome", "decision", "outcome"]
    assert len(ledger.decisions) == 2
    assert len(ledger.outcomes) == 2
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[1]["success"] is True
    assert logged.count('tools/call "secret" with no id was ignored.') == 2
    assert "SUPERSECRETARG" not in logged


def test_http_single_tools_call_missing_sse_reply_is_still_a_failure(capsys):
    runs = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            runs.append(message["params"]["name"])
            _begin_sse(self)
            _write_chunk(
                self,
                _sse_bytes(
                    {
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {"note": "SUPERSECRETBODY"},
                    }
                ),
            )
            _end_chunk(self)

        def log_message(self, fmt, *args):
            return None

    with _proxied_tool(ToolHandler) as (ledger, base):
        with requests.post(
            base,
            data=json.dumps(_call(4, arguments={"city": "Paris"})).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            stream=True,
            timeout=5,
        ) as resp:
            assert resp.status_code == 200
            assert "text/event-stream" in resp.headers.get("Content-Type", "")
            events, text = _collect_sse(resp)
    logged = capsys.readouterr().err
    assert "SUPERSECRETBODY" not in logged
    assert "an SSE reply was not read." in logged
    assert "SUPERSECRETBODY" in text
    replies = [item for item in events if "method" not in item]
    assert len(replies) == 1
    assert replies[0]["id"] == 4
    assert replies[0]["error"]["message"] == "The tool failed."
    assert runs == ["weather"]
    assert ledger.order == ["decision", "outcome"]
    assert ledger.outcomes[0]["success"] is False
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(
        {"error_type": "ToolServerError"}
    )


def _tool_reply(message, text):
    return {
        "jsonrpc": "2.0",
        "id": message["id"],
        "result": {"content": [{"type": "text", "text": text}]},
    }


def _progress(note):
    return {
        "jsonrpc": "2.0",
        "method": "notifications/progress",
        "params": {"note": note},
    }


def _sse_array(items):
    return b"data: " + json.dumps(items, separators=(",", ":")).encode() + b"\n\n"


def _assert_tool_outcome(ledger, reply):
    assert ledger.order == ["decision", "outcome"]
    assert len(ledger.decisions) == 1
    assert len(ledger.outcomes) == 1
    assert ledger.outcomes[0]["success"] is True
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(reply)


def test_http_sse_forwards_a_notification_after_the_reply_in_the_same_event():
    runs = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            runs.append(message["params"]["name"])
            reply = _tool_reply(message, "ok")
            _begin_sse(self)
            _write_chunk(self, _sse_array([reply, _progress("after")]))
            _end_chunk(self)

        def log_message(self, fmt, *args):
            return None

    with _proxied_tool(ToolHandler) as (ledger, base):
        with requests.post(
            base,
            data=json.dumps(_call(4, arguments={"city": "Paris"})).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            stream=True,
            timeout=5,
        ) as resp:
            assert resp.status_code == 200
            assert "text/event-stream" in resp.headers.get("Content-Type", "")
            events, _text = _collect_sse(resp)
    assert len(events) == 2
    assert events[0]["id"] == 4
    assert "method" not in events[0]
    assert events[0]["result"]["content"][0]["text"] == "ok"
    assert events[1]["method"] == "notifications/progress"
    assert events[1]["params"]["note"] == "after"
    assert [item.get("id") for item in events].count(4) == 1
    assert runs == ["weather"]
    _assert_tool_outcome(ledger, events[0])


def test_http_sse_skips_a_trailing_object_whose_method_is_not_a_string():
    runs = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            runs.append(message["params"]["name"])
            reply = _tool_reply(message, "ok")
            _begin_sse(self)
            _write_chunk(
                self,
                _sse_array(
                    [
                        reply,
                        {
                            "jsonrpc": "2.0",
                            "method": None,
                            "params": {"note": "null-method"},
                        },
                        {
                            "jsonrpc": "2.0",
                            "method": 5,
                            "params": {"note": "number-method"},
                        },
                        _progress("kept"),
                    ]
                ),
            )
            _end_chunk(self)

        def log_message(self, fmt, *args):
            return None

    with _proxied_tool(ToolHandler) as (ledger, base):
        with requests.post(
            base,
            data=json.dumps(_call(4, arguments={"city": "Paris"})).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            stream=True,
            timeout=5,
        ) as resp:
            assert resp.status_code == 200
            assert "text/event-stream" in resp.headers.get("Content-Type", "")
            events, text = _collect_sse(resp)
    assert [item.get("method") for item in events] == [
        None,
        "notifications/progress",
    ]
    assert events[0]["id"] == 4
    assert events[0]["result"]["content"][0]["text"] == "ok"
    assert events[1]["params"]["note"] == "kept"
    assert "null-method" not in text
    assert "number-method" not in text
    assert [item.get("id") for item in events].count(4) == 1
    assert runs == ["weather"]
    _assert_tool_outcome(ledger, events[0])


def test_http_sse_forwards_a_same_event_notification_after_an_earlier_event():
    runs = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            runs.append(message["params"]["name"])
            reply = _tool_reply(message, "ok")
            _begin_sse(self)
            _write_chunk(self, _sse_bytes(_progress("before")))
            _write_chunk(self, _sse_array([reply, _progress("after")]))
            _end_chunk(self)

        def log_message(self, fmt, *args):
            return None

    with _proxied_tool(ToolHandler) as (ledger, base):
        with requests.post(
            base,
            data=json.dumps(_call(4, arguments={"city": "Paris"})).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            stream=True,
            timeout=5,
        ) as resp:
            assert resp.status_code == 200
            assert "text/event-stream" in resp.headers.get("Content-Type", "")
            events, _text = _collect_sse(resp)
    assert [item.get("method") for item in events] == [
        "notifications/progress",
        None,
        "notifications/progress",
    ]
    assert events[0]["params"]["note"] == "before"
    assert events[1]["id"] == 4
    assert "method" not in events[1]
    assert events[1]["result"]["content"][0]["text"] == "ok"
    assert events[2]["params"]["note"] == "after"
    assert [item.get("id") for item in events].count(4) == 1
    assert runs == ["weather"]
    _assert_tool_outcome(ledger, events[1])


def test_http_batch_forwards_a_notification_after_the_tool_reply_in_the_same_event():
    runs = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            if message.get("method") == "ping":
                _send_json(
                    self,
                    {"jsonrpc": "2.0", "id": message["id"], "result": {"pong": True}},
                )
                return
            runs.append(message["params"]["name"])
            reply = _tool_reply(message, "ok")
            _begin_sse(self)
            _write_chunk(self, _sse_array([reply, _progress("after")]))
            _end_chunk(self)

        def log_message(self, fmt, *args):
            return None

    with _proxied_tool(ToolHandler) as (ledger, base):
        with requests.post(
            base,
            data=json.dumps(
                [
                    _call(4, arguments={"city": "Paris"}),
                    {"jsonrpc": "2.0", "id": 7, "method": "ping"},
                ]
            ).encode(),
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            stream=True,
            timeout=5,
        ) as resp:
            assert resp.status_code == 200
            assert "text/event-stream" in resp.headers.get("Content-Type", "")
            events, _text = _collect_sse(resp)
    assert [item.get("id") for item in events] == [4, None, 7]
    assert "method" not in events[0]
    assert events[0]["result"]["content"][0]["text"] == "ok"
    assert events[1]["method"] == "notifications/progress"
    assert events[1]["params"]["note"] == "after"
    assert events[2]["result"]["pong"] is True
    assert [item.get("id") for item in events].count(4) == 1
    assert [item.get("id") for item in events].count(7) == 1
    assert runs == ["weather"]
    _assert_tool_outcome(ledger, events[0])


def test_http_sse_does_not_wait_for_a_notification_in_a_later_event():
    release = threading.Event()
    holding = threading.Event()
    runs = []

    class ToolHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_POST(self):  # noqa: N802
            message = _read_request(self)
            runs.append(message["params"]["name"])
            _begin_sse(self)
            _write_chunk(self, _sse_bytes(_tool_reply(message, "held")))
            holding.set()
            release.wait(5)
            try:
                _write_chunk(self, _sse_bytes(_progress("later")))
            except OSError:
                return
            _end_chunk(self)

        def log_message(self, fmt, *args):
            return None

    try:
        with _proxied_tool(ToolHandler) as (ledger, base):
            started = time.monotonic()
            resp = requests.post(
                base,
                data=json.dumps(_call(4, arguments={"city": "Paris"})).encode(),
                headers={
                    "Content-Type": "application/json",
                    "Accept": "application/json, text/event-stream",
                },
                timeout=2,
            )
            elapsed = time.monotonic() - started
            assert holding.wait(1)
            assert not release.is_set()
            assert elapsed < 1.5
            assert resp.status_code == 200
            assert "text/event-stream" not in resp.headers.get("Content-Type", "")
            body = resp.json()
            assert body["id"] == 4
            assert body["result"]["content"][0]["text"] == "held"
            assert "later" not in resp.text
            assert "notifications/progress" not in resp.text
            assert runs == ["weather"]
            _assert_tool_outcome(ledger, body)
    finally:
        release.set()
