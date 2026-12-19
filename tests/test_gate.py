"""The tool runs only after a decision event hash."""

import json
import time

from audifact_runtime.errors import ReceiptError
from audifact_runtime.gate import (
    ARGUMENTS_NOT_JSON,
    DECISION_ERROR,
    DECISION_MISSING,
    DECISION_TIMEOUT,
    OUTCOME_ERROR,
    gate_tool_call,
)
from audifact_runtime.hashing import result_sha256, tool_call_sha256


class FakeLedger:
    def __init__(self, mode="ok", sleep=0.0):
        self.mode = mode
        self.sleep = sleep
        self.decisions = []
        self.outcomes = []
        self.order = []

    def log_decision(self, *, tool_name, label, tool_call_sha256, timeout):
        self.order.append("decision")
        self.decisions.append(
            {
                "tool_name": tool_name,
                "label": label,
                "tool_call_sha256": tool_call_sha256,
                "timeout": timeout,
            }
        )
        if self.mode == "slow":
            time.sleep(self.sleep)
            return "ab" * 32
        if self.mode == "timeout":
            raise ReceiptError(DECISION_TIMEOUT, kind="timeout")
        if self.mode == "error":
            raise ReceiptError(DECISION_ERROR, kind="error")
        if self.mode == "rejected":
            raise ReceiptError(
                "Audifact rejected the decision (POLICY). The tool was not run.",
                kind="rejected",
            )
        if self.mode == "explode":
            raise RuntimeError("SUPERSECRET")
        if self.mode == "nohash":
            return "not-a-hash"
        return "ab" * 32

    def log_outcome(self, *, decision_event_hash, result_sha256, success, label, timeout):
        self.order.append("outcome")
        self.outcomes.append(
            {
                "decision_event_hash": decision_event_hash,
                "result_sha256": result_sha256,
                "success": success,
                "label": label,
                "timeout": timeout,
            }
        )
        if self.mode == "outcome_fail":
            raise ReceiptError(OUTCOME_ERROR, kind="error")
        return "cd" * 32


def test_tool_runs_only_after_receipt():
    ledger = FakeLedger()
    seen = {}

    def invoke():
        seen["order"] = list(ledger.order)
        return {"ok": True, "temp_c": 18}

    result = gate_tool_call(
        "weather",
        {"city": "Paris"},
        invoke,
        ledger=ledger,
        timeout=2,
    )
    assert seen["order"] == ["decision"]
    assert result.ran is True
    assert result.blocked is False
    assert result.tool_result == {"ok": True, "temp_c": 18}
    assert result.decision_event_hash == "ab" * 32
    assert result.outcome_event_hash == "cd" * 32
    assert ledger.order == ["decision", "outcome"]


def test_timeout_does_not_run_tool():
    ledger = FakeLedger(mode="timeout")
    result = gate_tool_call("weather", {"city": "Paris"}, _boom, ledger=ledger, timeout=2)
    assert result.ran is False
    assert result.blocked is True
    assert result.error == DECISION_TIMEOUT
    assert ledger.outcomes == []


def test_late_receipt_does_not_run_tool():
    ledger = FakeLedger(mode="slow", sleep=0.3)
    calls = []
    result = gate_tool_call(
        "weather",
        {},
        lambda: calls.append("ran"),
        ledger=ledger,
        timeout=0.05,
    )
    assert result.blocked is True
    assert result.ran is False
    assert result.error == DECISION_TIMEOUT
    assert calls == []
    time.sleep(0.4)
    assert calls == []
    assert ledger.outcomes == []


def test_ledger_error_does_not_run_tool():
    ledger = FakeLedger(mode="error")
    result = gate_tool_call("weather", {}, _boom, ledger=ledger, timeout=2)
    assert result.blocked is True
    assert result.error == DECISION_ERROR
    assert ledger.outcomes == []


def test_unexpected_ledger_exception_hides_the_message():
    ledger = FakeLedger(mode="explode")
    result = gate_tool_call("weather", {}, _boom, ledger=ledger, timeout=2)
    assert result.blocked is True
    assert result.error == DECISION_ERROR
    assert "SUPERSECRET" not in result.error


def test_rejection_does_not_run_tool():
    ledger = FakeLedger(mode="rejected")
    result = gate_tool_call("weather", {}, _boom, ledger=ledger, timeout=2)
    assert result.blocked is True
    assert "rejected" in result.error
    assert ledger.outcomes == []


def test_missing_hash_does_not_run_tool():
    ledger = FakeLedger(mode="nohash")
    result = gate_tool_call("weather", {}, _boom, ledger=ledger, timeout=2)
    assert result.blocked is True
    assert result.error == DECISION_MISSING
    assert ledger.outcomes == []


def test_outcome_is_linked_and_hashes_result():
    ledger = FakeLedger()
    result_body = {"ok": True, "temp_c": 18}
    arguments = {"city": "Paris"}
    result = gate_tool_call("weather", arguments, lambda: result_body, ledger=ledger, timeout=2)
    outcome = ledger.outcomes[0]
    assert outcome["decision_event_hash"] == result.decision_event_hash
    assert outcome["success"] is True
    assert outcome["result_sha256"] == result_sha256(result_body)
    assert ledger.decisions[0]["tool_call_sha256"] == tool_call_sha256("weather", arguments)


def test_failed_tool_writes_failure_outcome():
    ledger = FakeLedger()

    def invoke():
        raise RuntimeError("SUPERSECRETRESULT")

    result = gate_tool_call("weather", {"city": "Paris"}, invoke, ledger=ledger, timeout=2)
    assert result.ran is True
    assert result.blocked is False
    assert result.error == "The tool failed."
    assert "SUPERSECRET" not in (result.error or "")
    outcome = ledger.outcomes[0]
    assert outcome["success"] is False
    assert outcome["decision_event_hash"] == result.decision_event_hash
    assert outcome["result_sha256"] == result_sha256({"error_type": "RuntimeError"})
    assert "SUPERSECRET" not in json.dumps(ledger.outcomes)


def test_is_error_response_is_failure():
    ledger = FakeLedger()
    payload = {"jsonrpc": "2.0", "id": 1, "result": {"isError": True, "content": []}}
    result = gate_tool_call("weather", {}, lambda: payload, ledger=ledger, timeout=2)
    assert result.ran is True
    assert result.tool_result is payload
    assert result.error is None
    assert ledger.outcomes[0]["success"] is False
    assert ledger.outcomes[0]["result_sha256"] == result_sha256(payload)


def test_tool_error_object_is_failure():
    ledger = FakeLedger()
    payload = {"jsonrpc": "2.0", "id": 1, "error": {"code": -32000, "message": "nope"}}
    result = gate_tool_call("weather", {}, lambda: payload, ledger=ledger, timeout=2)
    assert result.tool_result is payload
    assert ledger.outcomes[0]["success"] is False


def test_outcome_write_failure_keeps_tool_result():
    ledger = FakeLedger(mode="outcome_fail")
    result = gate_tool_call(
        "weather",
        {"city": "Paris"},
        lambda: {"temp": 18},
        ledger=ledger,
        timeout=2,
        outcome_attempts=3,
        outcome_pause=0,
    )
    assert result.ran is True
    assert result.tool_result == {"temp": 18}
    assert result.outcome_event_hash is None
    assert result.outcome_error == OUTCOME_ERROR
    assert result.decision_event_hash == "ab" * 32


def test_arguments_are_not_stored():
    ledger = FakeLedger()
    arguments = {"password": "SUPERSECRETARG", "city": "Paris"}
    gate_tool_call(
        "weather",
        arguments,
        lambda: {"token": "SUPERSECRETRESULT"},
        ledger=ledger,
        timeout=2,
    )
    blob = json.dumps({"decisions": ledger.decisions, "outcomes": ledger.outcomes})
    assert "SUPERSECRETARG" not in blob
    assert "SUPERSECRETRESULT" not in blob
    assert ledger.decisions[0]["label"] == "weather"


def test_non_json_arguments_block_before_receipt():
    ledger = FakeLedger()
    result = gate_tool_call("weather", {"bad": {1, 2}}, _boom, ledger=ledger, timeout=2)
    assert result.blocked is True
    assert result.error == ARGUMENTS_NOT_JSON
    assert ledger.decisions == []


def test_zero_timeout_does_not_call_ledger():
    ledger = FakeLedger()
    result = gate_tool_call("weather", {}, _boom, ledger=ledger, timeout=0)
    assert result.blocked is True
    assert result.error == DECISION_TIMEOUT
    assert ledger.decisions == []


def _boom():
    raise AssertionError("the tool ran")
