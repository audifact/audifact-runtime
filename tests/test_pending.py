"""A failed outcome write is saved, then sent later. The tool is not run again."""

import contextlib
import io
import json
import re

from audifact_runtime.errors import ReceiptError
from audifact_runtime.gate import OUTCOME_ERROR, flush_pending, gate_tool_call
from audifact_runtime.hashing import result_sha256
from audifact_runtime.pending import PendingStore
from audifact_runtime.proxy import proxy_message

TIME_LABEL = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class ScriptedLedger:
    def __init__(self, outcome_failures=0):
        self.outcome_failures = outcome_failures
        self.decisions = []
        self.outcomes = []

    def log_decision(self, *, tool_name, label, tool_call_sha256, timeout):
        self.decisions.append(
            {
                "tool_name": tool_name,
                "label": label,
                "tool_call_sha256": tool_call_sha256,
                "timeout": timeout,
            }
        )
        return f"{len(self.decisions):02x}" + ("ab" * 31)

    def log_outcome(self, *, decision_event_hash, result_sha256, success, label, timeout):
        if self.outcome_failures > 0:
            self.outcome_failures -= 1
            raise ReceiptError(OUTCOME_ERROR, kind="error")
        self.outcomes.append(
            {
                "decision_event_hash": decision_event_hash,
                "result_sha256": result_sha256,
                "success": success,
                "label": label,
                "timeout": timeout,
            }
        )
        return "cd" * 32


class CountingUpstream:
    def __init__(self):
        self.calls = []

    def exchange(self, message):
        self.calls.append(message)
        if "id" not in message:
            return None
        return {
            "jsonrpc": "2.0",
            "id": message["id"],
            "result": {"content": [{"type": "text", "text": "ok"}]},
        }


def test_retry_then_accept_does_not_save(tmp_path):
    ledger = ScriptedLedger(outcome_failures=2)
    store = PendingStore(tmp_path / "pending.json")
    ran = []
    result = gate_tool_call(
        "weather",
        {"city": "Paris"},
        lambda: ran.append("ran") or {"ok": True},
        ledger=ledger,
        timeout=2,
        pending=store,
        outcome_attempts=3,
        outcome_pause=0,
    )
    assert ran == ["ran"]
    assert result.outcome_event_hash == "cd" * 32
    assert result.outcome_pending is False
    assert store.entries() == []
    assert len(ledger.outcomes) == 1


def test_failed_outcome_is_saved_and_written_on_next_start(tmp_path):
    ledger = ScriptedLedger(outcome_failures=3)
    store = PendingStore(tmp_path / "pending.json")
    ran = []
    arguments = {"password": "SUPERSECRETARG"}
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        result = gate_tool_call(
            "weather",
            arguments,
            lambda: ran.append("ran") or {"token": "SUPERSECRETRESULT"},
            ledger=ledger,
            timeout=2,
            pending=store,
            request_id=42,
            outcome_attempts=3,
            outcome_pause=0,
        )
    assert ran == ["ran"]
    assert result.ran is True
    assert result.tool_result == {"token": "SUPERSECRETRESULT"}
    assert result.outcome_event_hash is None
    assert result.outcome_pending is True
    saved = store.entries()
    assert len(saved) == 1
    assert saved[0].decision_event_hash == result.decision_event_hash
    assert saved[0].result_sha256 == result_sha256({"token": "SUPERSECRETRESULT"})
    assert saved[0].success is True
    assert saved[0].tool_name == "weather"
    assert saved[0].request_id == "42"
    assert TIME_LABEL.match(saved[0].recorded_at)
    text = (tmp_path / "pending.json").read_text(encoding="utf-8")
    assert "SUPERSECRETARG" not in text
    assert "SUPERSECRETRESULT" not in text
    log = stderr.getvalue()
    assert "outcome pending" in log
    assert result.decision_event_hash in log
    assert "SUPERSECRETARG" not in log
    assert "SUPERSECRETRESULT" not in log
    assert ledger.outcomes == []

    later = ScriptedLedger()
    later_log = io.StringIO()
    with contextlib.redirect_stderr(later_log):
        flush_pending(store, later, timeout=2, attempts=1, pause=0)
    assert ran == ["ran"]
    assert later.decisions == []
    assert len(later.outcomes) == 1
    assert later.outcomes[0]["decision_event_hash"] == result.decision_event_hash
    assert later.outcomes[0]["result_sha256"] == saved[0].result_sha256
    assert later.outcomes[0]["success"] is True
    assert later.outcomes[0]["label"] == "weather"
    assert store.entries() == []
    assert "wrote pending outcome" in later_log.getvalue()


def test_failed_tool_outcome_is_written_later_without_running_again(tmp_path):
    ledger = ScriptedLedger(outcome_failures=1)
    store = PendingStore(tmp_path / "pending.json")
    ran = []

    def invoke():
        ran.append("ran")
        raise RuntimeError("SUPERSECRETRESULT")

    result = gate_tool_call(
        "weather",
        {"password": "SUPERSECRETARG"},
        invoke,
        ledger=ledger,
        timeout=2,
        pending=store,
        request_id="call-1",
        outcome_attempts=1,
        outcome_pause=0,
    )
    assert result.error == "The tool failed."
    assert result.outcome_pending is True
    saved = store.entries()[0]
    assert saved.success is False
    assert saved.result_sha256 == result_sha256({"error_type": "RuntimeError"})
    assert "SUPERSECRET" not in (tmp_path / "pending.json").read_text(encoding="utf-8")

    later = ScriptedLedger()
    flush_pending(store, later, timeout=2, attempts=1, pause=0)
    assert ran == ["ran"]
    assert later.outcomes[0]["decision_event_hash"] == result.decision_event_hash
    assert later.outcomes[0]["success"] is False
    assert store.entries() == []


def test_next_gated_call_flushes_pending_before_the_new_tool(tmp_path):
    ledger = ScriptedLedger(outcome_failures=1)
    store = PendingStore(tmp_path / "pending.json")
    first = []
    second = []
    first_result = gate_tool_call(
        "weather",
        {},
        lambda: first.append("ran") or {"ok": True},
        ledger=ledger,
        timeout=2,
        pending=store,
        request_id=1,
        outcome_attempts=1,
        outcome_pause=0,
    )
    assert first == ["ran"]
    assert len(store.entries()) == 1

    second_result = gate_tool_call(
        "clock",
        {},
        lambda: second.append("ran") or {"ok": True},
        ledger=ledger,
        timeout=2,
        pending=store,
        request_id=2,
        outcome_attempts=1,
        outcome_pause=0,
    )
    assert first == ["ran"]
    assert second == ["ran"]
    assert second_result.ran is True
    assert second_result.outcome_pending is False
    assert store.entries() == []
    assert [item["decision_event_hash"] for item in ledger.outcomes] == [
        first_result.decision_event_hash,
        second_result.decision_event_hash,
    ]
    assert ledger.outcomes[0]["label"] == "weather"
    assert ledger.outcomes[1]["label"] == "clock"
    assert len(ledger.decisions) == 2


def test_refused_flush_keeps_the_row_and_does_not_run_the_tool(tmp_path):
    ledger = ScriptedLedger(outcome_failures=1)
    store = PendingStore(tmp_path / "pending.json")
    ran = []
    result = gate_tool_call(
        "weather",
        {},
        lambda: ran.append("ran") or {"ok": True},
        ledger=ledger,
        timeout=2,
        pending=store,
        outcome_attempts=1,
        outcome_pause=0,
    )
    still_failing = ScriptedLedger(outcome_failures=5)
    flush_pending(store, still_failing, timeout=2, attempts=2, pause=0)
    assert ran == ["ran"]
    assert still_failing.decisions == []
    assert still_failing.outcomes == []
    assert store.entries()[0].decision_event_hash == result.decision_event_hash


def test_proxy_returns_the_tool_response_without_a_follow_up(tmp_path):
    ledger = ScriptedLedger(outcome_failures=2)
    store = PendingStore(tmp_path / "pending.json")
    upstream = CountingUpstream()
    message = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "weather", "arguments": {"password": "SUPERSECRETARG"}},
    }
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        reply = proxy_message(
            message,
            upstream,
            ledger,
            timeout=2,
            pending=store,
            outcome_attempts=2,
            outcome_pause=0,
        )
    assert reply["result"]["content"][0]["text"] == "ok"
    assert "pending" not in json.dumps(reply)
    assert "event_hash" not in json.dumps(reply)
    assert len(upstream.calls) == 1
    assert store.entries()[0].request_id == "7"
    assert "outcome pending" in stderr.getvalue()
    assert "SUPERSECRETARG" not in stderr.getvalue()

    later = ScriptedLedger()
    flush_pending(store, later, timeout=2, attempts=1, pause=0)
    assert len(upstream.calls) == 1
    assert later.outcomes[0]["decision_event_hash"] == store_decision(ledger)
    assert store.entries() == []


def test_corrupt_pending_file_is_left_in_place(tmp_path):
    path = tmp_path / "pending.json"
    path.write_text("SUPERSECRETFILE\n", encoding="utf-8")
    store = PendingStore(path)
    ledger = ScriptedLedger()
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        flush_pending(store, ledger, timeout=2, attempts=1, pause=0)
    assert path.read_text(encoding="utf-8") == "SUPERSECRETFILE\n"
    assert ledger.outcomes == []
    assert "could not read" in stderr.getvalue()
    assert "SUPERSECRETFILE" not in stderr.getvalue()


def store_decision(ledger: ScriptedLedger) -> str:
    return "01" + ("ab" * 31)
