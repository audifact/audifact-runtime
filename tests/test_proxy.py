"""MCP proxy: gate tools/call, pass everything else through."""

import io
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import requests

from audifact_runtime.framing import read_message, write_message
from audifact_runtime.gate import DECISION_TIMEOUT
from audifact_runtime.hashing import result_sha256, tool_call_sha256
from audifact_runtime.http_proxy import serve_http
from audifact_runtime.proxy import proxy_message
from audifact_runtime.stdio_proxy import serve_stdio
sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_gate import FakeLedger  # noqa: E402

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


def test_framing_roundtrip():
    buf = io.BytesIO()
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {"q": "cafe"}}
    write_message(buf, message)
    buf.seek(0)
    assert read_message(buf) == message

    buf = io.BytesIO()
    batch = [message, {"jsonrpc": "2.0", "method": "notifications/initialized"}]
    write_message(buf, batch)
    buf.seek(0)
    assert read_message(buf) == batch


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
