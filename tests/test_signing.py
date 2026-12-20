"""Managed signing and client Ed25519 signing. No live Audifact calls."""

import base64
import contextlib
import hashlib
import io
import json
import sys
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import requests
from audifact import AudifactClient
from nacl.signing import VerifyKey

from audifact_runtime.__main__ import main
from audifact_runtime.errors import ReceiptError
from audifact_runtime.gate import PendingFlusher, gate_tool_call
from audifact_runtime.pending import PendingOutcome, PendingStore
from audifact_runtime.hashing import result_sha256, tool_call_sha256
from audifact_runtime.ledger import (
    ClientLedger,
    ManagedLedger,
    RuntimeConfig,
    config_from_env,
    load_private_key_b64,
    open_ledger,
)


def test_config_requires_api_key():
    with pytest.raises(ReceiptError) as caught:
        config_from_env({})
    assert "AUDIFACT_API_KEY" in str(caught.value)


def test_config_timeout_and_defaults():
    config = config_from_env({"AUDIFACT_API_KEY": "abc"})
    assert config.base_url == "https://api.audifact.io"
    assert config.agent_name == "audifact-runtime"
    assert config.timeout == 10.0
    assert config.private_key_path is None
    assert config.pending_path.endswith("/.local/state/audifact-runtime/pending.sqlite")
    assert config.local_path.endswith("/.local/state/audifact-runtime/local.sqlite")

    config = config_from_env(
        {
            "AUDIFACT_API_KEY": "abc",
            "AUDIFACT_TIMEOUT": "2.5",
            "AUDIFACT_AGENT_NAME": "box",
            "AUDIFACT_BASE_URL": "https://example.test/root/",
            "AUDIFACT_PENDING_PATH": "~/outcomes.json",
            "AUDIFACT_LOCAL_PATH": "~/local.sqlite",
        }
    )
    assert config.timeout == 2.5
    assert config.agent_name == "box"
    assert config.base_url == "https://example.test/root"
    assert config.pending_path.endswith("/outcomes.json")
    assert config.local_path.endswith("/local.sqlite")

    with pytest.raises(ReceiptError):
        config_from_env({"AUDIFACT_API_KEY": "abc", "AUDIFACT_TIMEOUT": "0"})
    with pytest.raises(ReceiptError):
        config_from_env({"AUDIFACT_API_KEY": "abc", "AUDIFACT_TIMEOUT": "nope"})


def test_bad_key_file_does_not_leak_contents(tmp_path):
    path = tmp_path / "agent.key"
    path.write_text("SUPERSECRETKEYMATERIAL\n", encoding="utf-8")
    with pytest.raises(ReceiptError) as caught:
        load_private_key_b64(str(path))
    assert "SUPERSECRETKEYMATERIAL" not in str(caught.value)

    config = RuntimeConfig(
        api_key="test-audifact-key",
        base_url="http://127.0.0.1:9",
        private_key_path=str(path),
        timeout=2,
        agent_name="audifact-runtime",
    )
    with pytest.raises(ReceiptError) as caught:
        open_ledger(config)
    assert "SUPERSECRETKEYMATERIAL" not in str(caught.value)


def test_open_ledger_managed_by_default():
    ledger = open_ledger(
        RuntimeConfig(
            api_key="test-audifact-key",
            base_url="http://127.0.0.1:9",
            private_key_path=None,
            timeout=2,
            agent_name="audifact-runtime",
        )
    )
    assert isinstance(ledger, ManagedLedger)


def test_open_ledger_uses_client_key(tmp_path):
    keys = AudifactClient.generate_keypair()
    path = tmp_path / "agent.key"
    path.write_text(keys["private_key"] + "\n", encoding="utf-8")
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        ledger = open_ledger(
            RuntimeConfig(
                api_key="test-audifact-key",
                base_url="http://127.0.0.1:9",
                private_key_path=str(path),
                timeout=2,
                agent_name="runtime-test",
            )
        )
    assert isinstance(ledger, ClientLedger)
    assert ledger.public_key == keys["public_key"]
    assert keys["private_key"] not in stderr.getvalue()


def test_client_signing_registers_public_key_and_signs(monkeypatch):
    keys = AudifactClient.generate_keypair()
    posts = []

    class FakeResp:
        def __init__(self, payload, status=200):
            self.status_code = status
            self.ok = status < 400
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self):
            return self._payload

    def fake_post(self, url, data=None, json=None, **kwargs):  # noqa: A002
        posts.append(
            {
                "url": url,
                "data": data,
                "json": json,
                "headers": kwargs.get("headers") or {},
                "session_key": self.headers.get("X-API-Key"),
            }
        )
        if url.endswith("/agents"):
            return FakeResp({"id": "agent-1"})
        if url.endswith("/events"):
            raw = data if isinstance(data, bytes) else str(data).encode()
            return FakeResp({"event_hash": hashlib.sha256(raw).hexdigest(), "status": "accepted"})
        raise AssertionError(url)

    def fake_get(self, url, **kwargs):
        raise AssertionError("unexpected GET " + url)

    monkeypatch.setattr(requests.Session, "post", fake_post)
    monkeypatch.setattr(requests.Session, "get", fake_get)

    arguments = {"city": "Paris", "password": "SUPERSECRETARG"}
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        ledger = ClientLedger(
            api_key="test-audifact-key",
            base_url="http://127.0.0.1:9",
            agent_name="runtime-test",
            private_key_b64=keys["private_key"],
            timeout=2,
        )
        result = gate_tool_call(
            "weather",
            arguments,
            lambda: {"ok": True},
            ledger=ledger,
            timeout=2,
        )

    assert result.ran is True
    agent_posts = [item for item in posts if item["url"].endswith("/agents")]
    event_posts = [item for item in posts if item["url"].endswith("/events")]
    assert len(agent_posts) == 1
    assert len(event_posts) == 2
    assert agent_posts[0]["json"]["public_key"] == keys["public_key"]
    assert agent_posts[0]["json"]["name"] == "runtime-test"
    assert keys["private_key"] not in json.dumps(agent_posts[0]["json"])

    verify_key = VerifyKey(base64.b64decode(keys["public_key"]))
    decision_hash = None
    for index, post in enumerate(event_posts):
        body = post["data"]
        signature = base64.b64decode(post["headers"]["X-Signature"])
        verify_key.verify(body, signature)
        parsed = json.loads(body)
        text = body.decode()
        assert keys["private_key"] not in text
        assert "SUPERSECRETARG" not in text
        assert parsed["agent_public_key"] == keys["public_key"]
        assert post["session_key"] == "test-audifact-key"
        if index == 0:
            assert parsed["event_type"] == "decision"
            assert parsed["decision_type"] == "tool_call"
            assert parsed["context_json"]["tool_call_sha256"] == tool_call_sha256("weather", arguments)
            decision_hash = hashlib.sha256(body).hexdigest()
        else:
            assert parsed["event_type"] == "outcome"
            assert parsed["outcome_type"] == "tool_result"
            assert parsed["decision_event_hash"] == decision_hash
            assert parsed["outcome_value"] == 1.0
            assert parsed["output_json"]["result_sha256"] == result_sha256({"ok": True})
    assert result.decision_event_hash == decision_hash
    logged = stderr.getvalue()
    assert keys["private_key"] not in logged
    assert "SUPERSECRETARG" not in logged


def test_client_rejection_hides_body(monkeypatch):
    keys = AudifactClient.generate_keypair()

    class FakeResp:
        def __init__(self, payload, status=200):
            self.status_code = status
            self.ok = status < 400
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self):
            return self._payload

    def fake_post(self, url, data=None, json=None, **kwargs):  # noqa: A002
        if url.endswith("/agents"):
            return FakeResp({"id": "agent-1"})
        return FakeResp(
            {"detail": {"code": "BAD_SIGNATURE", "message": "leaked SUPERSECRETARG"}},
            status=400,
        )

    monkeypatch.setattr(requests.Session, "post", fake_post)
    monkeypatch.setattr(requests.Session, "get", lambda self, url, **kwargs: (_ for _ in ()).throw(AssertionError(url)))

    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        ledger = ClientLedger(
            api_key="test-audifact-key",
            base_url="http://127.0.0.1:9",
            agent_name="runtime-test",
            private_key_b64=keys["private_key"],
            timeout=2,
        )
        result = gate_tool_call(
            "weather",
            {"password": "SUPERSECRETARG"},
            _boom,
            ledger=ledger,
            timeout=2,
        )
    assert result.blocked is True
    assert result.ran is False
    assert "BAD_SIGNATURE" in result.error
    assert "SUPERSECRETARG" not in result.error
    assert "leaked" not in result.error
    assert keys["private_key"] not in stderr.getvalue()


def test_client_timeout_does_not_run_tool(monkeypatch):
    keys = AudifactClient.generate_keypair()

    def fake_post(self, url, data=None, json=None, **kwargs):  # noqa: A002
        raise requests.Timeout("slow SUPERSECRETARG")

    def fake_get(self, url, **kwargs):
        raise requests.Timeout("slow SUPERSECRETARG")

    monkeypatch.setattr(requests.Session, "post", fake_post)
    monkeypatch.setattr(requests.Session, "get", fake_get)
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        ledger = ClientLedger(
            api_key="test-audifact-key",
            base_url="http://127.0.0.1:9",
            agent_name="runtime-test",
            private_key_b64=keys["private_key"],
            timeout=2,
        )
        result = gate_tool_call("weather", {"password": "SUPERSECRETARG"}, _boom, ledger=ledger, timeout=2)
    assert result.blocked is True
    assert "timed out" in result.error
    assert "SUPERSECRETARG" not in result.error
    assert keys["private_key"] not in stderr.getvalue()


def test_gated_outcome_and_flush_use_separate_timeouts(tmp_path, monkeypatch):
    keys = AudifactClient.generate_keypair()
    first_outcome = threading.Event()
    both_outcomes = threading.Event()
    release = threading.Event()
    lock = threading.Lock()
    outcome_timeouts = []
    shared_timeouts = []
    decision_timeouts = []

    class FakeResp:
        def __init__(self, payload, status=200):
            self.status_code = status
            self.ok = status < 400
            self._payload = payload
            self.text = json.dumps(payload)

        def json(self):
            return self._payload

    ledger_box = {}

    def fake_post(self, url, data=None, **kwargs):
        if str(url).endswith("/agents"):
            return FakeResp({"id": "agent-1"})
        raw = data if isinstance(data, bytes) else str(data).encode()
        body = json.loads(raw)
        request_timeout = kwargs.get("timeout")
        if body.get("event_type") == "decision":
            decision_timeouts.append(request_timeout)
            shared_timeouts.append(ledger_box["ledger"]._client.timeout)
            return FakeResp({"event_hash": "ab" * 32, "status": "accepted"})
        with lock:
            outcome_timeouts.append(request_timeout)
            shared_timeouts.append(ledger_box["ledger"]._client.timeout)
            if len(outcome_timeouts) == 1:
                first_outcome.set()
            if len(outcome_timeouts) == 2:
                both_outcomes.set()
        assert both_outcomes.wait(5)
        assert release.wait(5)
        return FakeResp({"event_hash": "cd" * 32, "status": "accepted"})

    monkeypatch.setattr(requests.Session, "post", fake_post)
    monkeypatch.setattr(
        requests.Session,
        "get",
        lambda self, url, **kwargs: (_ for _ in ()).throw(AssertionError(url)),
    )
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        ledger = ClientLedger(
            api_key="test-audifact-key",
            base_url="http://127.0.0.1:9",
            agent_name="runtime-test",
            private_key_b64=keys["private_key"],
            timeout=10,
        )
    ledger_box["ledger"] = ledger
    assert ledger._client.timeout == 10
    store = PendingStore(tmp_path / "pending.sqlite")
    assert store.add(
        PendingOutcome(
            decision_event_hash="11" * 32,
            result_sha256="22" * 32,
            success=True,
            tool_name="weather",
            recorded_at="2026-01-01T00:00:00Z",
            request_id="old",
        ),
        now=datetime.now(timezone.utc) - timedelta(hours=1),
    )
    flusher = PendingFlusher(store, ledger, timeout=7.5, interval=30)
    runs = []

    def invoke():
        runs.append("weather")
        return {"ok": True}

    result_box = {}

    def run_gate():
        result_box["result"] = gate_tool_call(
            "weather",
            {"city": "Paris"},
            invoke,
            ledger=ledger,
            timeout=2.5,
            pending=store,
            flusher=flusher,
        )

    flusher.start()
    try:
        assert first_outcome.wait(5)
        gate = threading.Thread(target=run_gate)
        gate.start()
        assert both_outcomes.wait(5)
        assert ledger._client.timeout == 10
        assert set(outcome_timeouts) == {7.5, 2.5}
        release.set()
        gate.join(5)
    finally:
        release.set()
        flusher.stop()
    result = result_box["result"]
    assert result.ran is True
    assert result.blocked is False
    assert runs == ["weather"]
    assert decision_timeouts == [2.5]
    assert set(outcome_timeouts) == {7.5, 2.5}
    assert shared_timeouts
    assert set(shared_timeouts) == {10}
    assert ledger._client.timeout == 10
    assert keys["private_key"] not in stderr.getvalue()


def test_managed_signing_posts_hash_and_agent_name():
    httpd, calls = _audi_server("ok")
    ledger = _managed(httpd)
    arguments = {"city": "Paris", "password": "SUPERSECRETARG"}
    try:
        result = gate_tool_call(
            "weather",
            arguments,
            lambda: {"ok": True, "temp_c": 18},
            ledger=ledger,
            timeout=2,
        )
    finally:
        _stop(httpd)
    assert result.ran is True
    assert len(calls) == 2
    decision = json.loads(calls[0]["body"])
    outcome = json.loads(calls[1]["body"])
    assert calls[0]["path"] == "/mcp"
    assert calls[0]["api_key"] == "audifact-test-key"
    assert calls[0]["signature"] is None
    fields = decision["params"]["arguments"]
    assert decision["params"]["name"] == "log_decision"
    assert fields["agent_name"] == "audifact-runtime"
    assert fields["decision_type"] == "tool_call"
    assert "agent_private_key_b64" not in fields
    assert "signature" not in fields
    assert fields["context_json"]["tool_call_sha256"] == tool_call_sha256("weather", arguments)
    assert "SUPERSECRETARG" not in calls[0]["body"].decode()
    assert outcome["params"]["name"] == "log_outcome"
    assert outcome["params"]["arguments"]["decision_event_hash"] == hashlib.sha256(calls[0]["body"]).hexdigest()
    assert outcome["params"]["arguments"]["outcome_value"] == 1.0
    assert outcome["params"]["arguments"]["output_json"]["result_sha256"] == result_sha256(
        {"ok": True, "temp_c": 18}
    )
    assert "SUPERSECRETARG" not in calls[1]["body"].decode()


@pytest.mark.parametrize("mode", ["reject", "http400", "is_error"])
def test_managed_rejection_does_not_run_tool(mode):
    httpd, calls = _audi_server(mode)
    ledger = _managed(httpd)
    try:
        result = gate_tool_call(
            "weather",
            {"password": "SUPERSECRETARG"},
            _boom,
            ledger=ledger,
            timeout=2,
        )
    finally:
        _stop(httpd)
    assert result.blocked is True
    assert result.ran is False
    assert "SUPERSECRETARG" not in (result.error or "")
    assert calls
    assert "SUPERSECRETARG" not in calls[0]["body"].decode()
    if mode == "reject":
        assert "POLICY" in result.error
    if mode == "http400":
        assert "NOPE" in result.error


def test_managed_outcome_already_recorded_keeps_the_code():
    httpd, calls = _audi_server("already_recorded")
    ledger = _managed(httpd)
    try:
        with pytest.raises(ReceiptError) as caught:
            ledger.log_outcome(
                decision_event_hash="ab" * 32,
                result_sha256="cd" * 32,
                success=True,
                label="weather",
                timeout=2,
            )
    finally:
        _stop(httpd)
    assert caught.value.code == "OUTCOME_ALREADY_RECORDED"
    assert caught.value.kind == "rejected"
    assert "OUTCOME_ALREADY_RECORDED" in str(caught.value)
    assert "SUPERSECRETARG" not in str(caught.value)
    assert "echo" not in str(caught.value)
    assert calls


def test_sdk_outcome_rejection_keeps_the_code():
    from audifact import AudifactError

    from audifact_runtime.ledger import _raise_sdk

    with pytest.raises(ReceiptError) as caught:
        _raise_sdk(
            AudifactError("OUTCOME_ALREADY_RECORDED", "echo SUPERSECRETARG", 400),
            outcome=True,
        )
    assert caught.value.code == "OUTCOME_ALREADY_RECORDED"
    assert "SUPERSECRETARG" not in str(caught.value)


def test_managed_timeout_does_not_run_tool(monkeypatch):
    def boom(*args, **kwargs):
        raise requests.Timeout("slow SUPERSECRETARG")

    monkeypatch.setattr(requests, "post", boom)
    ledger = ManagedLedger(
        api_key="audifact-test-key",
        base_url="http://127.0.0.1:9",
        agent_name="audifact-runtime",
    )
    result = gate_tool_call(
        "weather",
        {"password": "SUPERSECRETARG"},
        _boom,
        ledger=ledger,
        timeout=2,
    )
    assert result.blocked is True
    assert result.error.startswith("Audifact timed out")
    assert "SUPERSECRETARG" not in result.error


def test_cli_requires_api_key(monkeypatch):
    for name in (
        "AUDIFACT_API_KEY",
        "AUDIFACT_PRIVATE_KEY_PATH",
        "AUDIFACT_BASE_URL",
        "AUDIFACT_TIMEOUT",
        "AUDIFACT_AGENT_NAME",
    ):
        monkeypatch.delenv(name, raising=False)
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        code = main(["stdio", "--", sys.executable, "-c", "print('ran')"])
    assert code == 2
    assert "AUDIFACT_API_KEY" in stderr.getvalue()


def _boom():
    raise AssertionError("the tool ran")


def _managed(httpd):
    port = httpd.server_address[1]
    return ManagedLedger(
        api_key="audifact-test-key",
        base_url=f"http://127.0.0.1:{port}",
        agent_name="audifact-runtime",
    )


def _audi_server(mode):
    calls = []

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):  # noqa: N802
            length = int(self.headers.get("Content-Length") or 0)
            body = self.rfile.read(length)
            calls.append(
                {
                    "path": self.path,
                    "body": body,
                    "api_key": self.headers.get("X-API-Key"),
                    "signature": self.headers.get("X-Signature"),
                }
            )
            if mode == "http400":
                raw = json.dumps(
                    {"detail": {"code": "NOPE", "message": "echo SUPERSECRETARG"}}
                ).encode()
                self._send(400, raw)
                return
            if mode == "reject":
                raw = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "error": {"code": "POLICY", "message": "echo SUPERSECRETARG"},
                    }
                ).encode()
                self._send(200, raw)
                return
            if mode == "is_error":
                raw = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "isError": True,
                            "content": [{"type": "text", "text": "echo SUPERSECRETARG"}],
                        },
                    }
                ).encode()
                self._send(200, raw)
                return
            if mode == "already_recorded":
                raw = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 1,
                        "result": {
                            "isError": True,
                            "structuredContent": {
                                "code": "OUTCOME_ALREADY_RECORDED",
                                "message": "echo SUPERSECRETARG",
                            },
                            "content": [
                                {
                                    "type": "text",
                                    "text": "OUTCOME_ALREADY_RECORDED: echo SUPERSECRETARG",
                                }
                            ],
                        },
                    }
                ).encode()
                self._send(200, raw)
                return
            digest = hashlib.sha256(body).hexdigest()
            raw = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"structuredContent": {"event_hash": digest}},
                }
            ).encode()
            self._send(200, raw)

        def _send(self, status, raw):
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def log_message(self, fmt, *args):
            return None

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.daemon_threads = True
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, calls


def _stop(httpd):
    httpd.shutdown()
    httpd.server_close()
