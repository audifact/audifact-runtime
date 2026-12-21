"""The local second record stays after the pending outcome is removed."""

import contextlib
import io
import json
import os
import sqlite3
import stat
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import requests

from audifact_runtime.__main__ import main
from audifact_runtime.check import AudifactHashCheck, AudifactOutcomeDecisionCheck
from audifact_runtime.compare import compare_records
from audifact_runtime.errors import ReceiptError
from audifact_runtime.gate import OUTCOME_ERROR, flush_pending, gate_tool_call
from audifact_runtime.hashing import canonical_json_bytes, sha256_hex
from audifact_runtime.ledger import ManagedLedger, _agent_public_key_from_mcp
from audifact_runtime.local import (
    LocalFileError,
    LocalRecord,
    LocalStore,
    UnreadableLocalRow,
    _may_restrict,
    missing_record_log,
)
from audifact_runtime.pending import PendingOutcome, PendingStore
from audifact_runtime.proxy import proxy_message

DECISION = "ab" * 32
OUTCOME = "cd" * 32
OTHER = "ef" * 32
PUBLIC = "agent-public-key"
SECRET = "SUPERSECRETARG"
_MISSING = object()


class FakeLedger:
    def __init__(self, mode="ok"):
        self.mode = mode
        self.public_key = PUBLIC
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
        if self.mode == "timeout":
            from audifact_runtime.gate import DECISION_TIMEOUT

            raise ReceiptError(DECISION_TIMEOUT, kind="timeout")
        return DECISION

    def log_outcome(self, *, decision_event_hash, result_sha256, success, label, timeout):
        if self.mode == "outcome_fail":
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
        return OUTCOME


class FakeCheck:
    def __init__(self, answer=True, outcome_decision_answer=_MISSING):
        self.answer = answer
        self.outcome_decision_answer = (
            answer if outcome_decision_answer is _MISSING else outcome_decision_answer
        )
        self.calls = []
        self.outcome_decision_calls = []

    def matches(self, **kwargs):
        self.calls.append(kwargs)
        if isinstance(self.answer, Exception):
            raise self.answer
        return self.answer

    def outcome_decision_matches(self, **kwargs):
        self.outcome_decision_calls.append(kwargs)
        if isinstance(self.outcome_decision_answer, Exception):
            raise self.outcome_decision_answer
        return self.outcome_decision_answer


def _decision_bytes(tool="weather", arguments=None):
    if arguments is None:
        arguments = {"city": "Paris"}
    return canonical_json_bytes({"arguments": arguments, "tool": tool})


def _remember(store, **overrides):
    tool = overrides.get("tool_name", "weather")
    arguments = overrides.get("arguments", {"city": "Paris"})
    decision_bytes = overrides.get("decision_bytes", _decision_bytes(tool, arguments))
    store.remember_decision(
        decision_event_hash=overrides.get("decision_event_hash", DECISION),
        agent_name=overrides.get("agent_name", "audifact-runtime"),
        agent_public_key=overrides.get("agent_public_key", PUBLIC),
        tool_name=tool,
        decision_bytes=decision_bytes,
        tool_call_sha256=overrides.get("tool_call_sha256", sha256_hex(decision_bytes)),
    )
    return decision_bytes


def _pair(store, *, pending=False, outcome_event_hash=OUTCOME, public=PUBLIC, outcome_decision=None, arguments=None, result=None, decision=DECISION):
    if arguments is None:
        arguments = {"city": "Paris", "password": SECRET}
    if result is None:
        result = {"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}
    decision_bytes = _decision_bytes(arguments=arguments)
    outcome_bytes = canonical_json_bytes(result)
    store.remember_outcome(
        decision_event_hash=decision,
        agent_name="audifact-runtime",
        agent_public_key=public,
        tool_name="weather",
        decision_bytes=decision_bytes,
        tool_call_sha256=sha256_hex(decision_bytes),
        outcome_bytes=outcome_bytes,
        result_sha256=sha256_hex(outcome_bytes),
        outcome_event_hash=outcome_event_hash,
        outcome_pending=pending,
        outcome_decision_event_hash=outcome_decision if outcome_decision is not None else decision,
    )
    return decision_bytes, outcome_bytes


def test_database_and_directory_are_owner_only(tmp_path):
    parent_mode = stat.S_IMODE(tmp_path.stat().st_mode)
    directory = tmp_path / "audifact-runtime"
    directory.mkdir()
    os.chmod(directory, 0o755)
    store = LocalStore(directory / "local.sqlite")
    previous = os.umask(0o022)
    try:
        _remember(store)
        assert store.records()
    finally:
        os.umask(previous)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o755
    assert stat.S_IMODE(tmp_path.stat().st_mode) == parent_mode
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    found = set()
    for suffix in ("-wal", "-shm", "-journal"):
        side = Path(str(store.path) + suffix)
        if side.exists():
            found.add(suffix)
            assert stat.S_IMODE(side.stat().st_mode) == 0o600
    assert "-wal" in found
    assert "-shm" in found
    journal = Path(str(store.path) + "-journal")
    journal.write_bytes(b"journal")
    os.chmod(journal, 0o644)
    assert store.records()
    assert stat.S_IMODE(journal.stat().st_mode) == 0o600
    assert _may_restrict(directory) is True
    assert _may_restrict(Path("/tmp")) is False
    assert _may_restrict(Path("/var/tmp")) is False
    assert _may_restrict(Path("/dev/shm")) is False
    assert _may_restrict(Path("/home")) is False
    assert _may_restrict(Path.home()) is False
    created_root = tmp_path / "created"
    created = LocalStore(created_root / "nested" / "local.sqlite")
    previous = os.umask(0o022)
    try:
        _remember(created, decision_event_hash=OTHER)
    finally:
        os.umask(previous)
    assert stat.S_IMODE(created_root.stat().st_mode) == 0o700
    assert stat.S_IMODE((created_root / "nested").stat().st_mode) == 0o700
    assert stat.S_IMODE(created.path.stat().st_mode) == 0o600


def test_shared_directory_is_not_changed(tmp_path, monkeypatch):
    directory = tmp_path / "shared"
    directory.mkdir()
    os.chmod(directory, 0o755)
    monkeypatch.setattr("audifact_runtime.local._may_restrict", lambda _directory: False)
    store = LocalStore(directory / "local.sqlite")
    _remember(store)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o755
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600


def test_database_operation_does_not_change_the_process_umask(tmp_path, monkeypatch):
    directory = tmp_path / "audifact-runtime"
    directory.mkdir()
    directory_mode = stat.S_IMODE(directory.stat().st_mode)
    store = LocalStore(directory / "local.sqlite")
    started = threading.Event()
    release = threading.Event()
    real_connect = sqlite3.connect

    def slow_connect(*args, **kwargs):
        started.set()
        assert release.wait(3)
        return real_connect(*args, **kwargs)

    monkeypatch.setattr("audifact_runtime.local.sqlite3.connect", slow_connect)
    previous = os.umask(0o022)
    holder = {}

    def add():
        try:
            _remember(store)
            holder["added"] = True
        except Exception as exc:  # noqa: BLE001
            holder["error"] = exc

    worker = threading.Thread(target=add)
    worker.start()
    try:
        assert started.wait(3)
        side = tmp_path / "other.txt"
        descriptor = os.open(str(side), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o666)
        os.close(descriptor)
        assert stat.S_IMODE(side.stat().st_mode) == 0o644
    finally:
        release.set()
        worker.join(3)
        os.umask(previous)
    assert not worker.is_alive()
    assert holder.get("added") is True
    assert stat.S_IMODE(directory.stat().st_mode) == directory_mode
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600


def test_first_decision_bytes_stay(tmp_path):
    store = LocalStore(tmp_path / "local.sqlite")
    first = _remember(store, agent_public_key=None)
    second = _decision_bytes(arguments={"city": "Lyon"})
    store.remember_decision(
        decision_event_hash=DECISION,
        agent_name="other",
        agent_public_key=PUBLIC,
        tool_name="other",
        decision_bytes=second,
        tool_call_sha256=sha256_hex(second),
    )
    saved = store.records()
    assert len(saved) == 1
    assert saved[0].decision_bytes == first
    assert saved[0].tool_name == "weather"
    assert saved[0].agent_public_key == PUBLIC


def test_gated_call_stores_canonical_bytes_and_not_the_ledger_body(tmp_path):
    store = LocalStore(tmp_path / "local.sqlite")
    ledger = FakeLedger()
    arguments = {"city": "café", "password": SECRET}
    reply = {"jsonrpc": "2.0", "id": 7, "result": {"ok": True, "temp_c": 18}}

    class Upstream:
        def exchange(self, message):
            return reply

    message = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "weather", "arguments": arguments},
    }
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        proxy_message(
            message,
            Upstream(),
            ledger,
            timeout=2,
            local=store,
            agent_name="box",
        )
    saved = store.records()
    assert len(saved) == 1
    row = saved[0]
    expected_decision = canonical_json_bytes({"arguments": arguments, "tool": "weather"})
    expected_outcome = canonical_json_bytes(reply)
    assert row.decision_bytes == expected_decision
    assert row.outcome_bytes == expected_outcome
    assert b"caf\\u00e9" not in row.decision_bytes
    assert "café".encode() in row.decision_bytes
    assert row.tool_call_sha256 == sha256_hex(expected_decision)
    assert row.result_sha256 == sha256_hex(expected_outcome)
    assert row.decision_event_hash == DECISION
    assert row.outcome_event_hash == OUTCOME
    assert row.outcome_pending is False
    assert row.agent_name == "box"
    assert row.tool_name == "weather"
    assert row.agent_public_key == PUBLIC
    assert row.outcome_decision_event_hash == DECISION
    assert ledger.decisions[0]["tool_call_sha256"] == row.tool_call_sha256
    sent = json.dumps(ledger.decisions + ledger.outcomes)
    assert SECRET not in sent
    assert "café" not in sent
    assert SECRET not in stderr.getvalue()


def test_exception_and_non_json_results_store_error_types(tmp_path):
    store = LocalStore(tmp_path / "local.sqlite")
    ledger = FakeLedger()

    def explode():
        raise ValueError(SECRET)

    failed = gate_tool_call(
        "weather",
        {"password": SECRET},
        explode,
        ledger=ledger,
        timeout=2,
        local=store,
    )
    assert failed.ran is True
    row = store.records()[0]
    assert row.outcome_bytes == canonical_json_bytes({"error_type": "ValueError"})
    assert SECRET.encode() not in row.outcome_bytes
    assert row.result_sha256 == sha256_hex(row.outcome_bytes)

    other = LocalStore(tmp_path / "other.sqlite")
    gate_tool_call(
        "weather",
        {"password": SECRET},
        lambda: {SECRET},
        ledger=FakeLedger(),
        timeout=2,
        local=other,
    )
    saved = other.records()[0]
    assert saved.outcome_bytes == canonical_json_bytes({"error_type": "result_not_json"})
    assert SECRET.encode() not in saved.outcome_bytes


def test_local_save_failure_still_runs_the_tool(tmp_path):
    blocker = tmp_path / "not-a-directory"
    blocker.write_text("x", encoding="utf-8")
    store = LocalStore(blocker / "local.sqlite")
    ledger = FakeLedger()
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        result = gate_tool_call(
            "weather",
            {"password": SECRET},
            lambda: {"ok": True},
            ledger=ledger,
            timeout=2,
            local=store,
        )
    assert result.ran is True
    assert result.blocked is False
    assert result.tool_result == {"ok": True}
    logged = stderr.getvalue()
    assert missing_record_log() in logged
    assert SECRET not in logged
    assert ledger.outcomes


def test_blocked_call_does_not_write_a_local_row(tmp_path):
    store = LocalStore(tmp_path / "local.sqlite")
    result = gate_tool_call(
        "weather",
        {"password": SECRET},
        lambda: (_ for _ in ()).throw(AssertionError("ran")),
        ledger=FakeLedger(mode="timeout"),
        timeout=2,
        local=store,
    )
    assert result.ran is False
    assert result.blocked is True
    assert store.records() == []


def test_local_row_stays_after_the_pending_outcome_is_removed(tmp_path):
    pending = PendingStore(tmp_path / "pending.sqlite")
    local = LocalStore(tmp_path / "local.sqlite")
    ledger = FakeLedger(mode="outcome_fail")
    arguments = {"password": SECRET}
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        result = gate_tool_call(
            "weather",
            arguments,
            lambda: {"ok": True},
            ledger=ledger,
            timeout=2,
            pending=pending,
            local=local,
        )
    assert result.outcome_pending is True
    assert result.ran is True
    assert [item.decision_event_hash for item in pending.entries()] == [DECISION]
    saved = local.records()
    assert len(saved) == 1
    assert saved[0].outcome_pending is True
    assert saved[0].outcome_event_hash is None
    assert saved[0].decision_bytes == _decision_bytes(arguments=arguments)
    assert pending.path != local.path

    class Accepting:
        public_key = PUBLIC
        outcomes = []

        def log_decision(self, **kwargs):
            raise AssertionError("flush must not write a decision")

        def log_outcome(self, **kwargs):
            self.outcomes.append(kwargs)
            return OUTCOME

    accepting = Accepting()
    later = datetime.now(timezone.utc) + timedelta(hours=1)
    flush_pending(pending, accepting, timeout=2, now=later, local=local)
    assert pending.entries() == []
    kept = local.records()
    assert len(kept) == 1
    assert kept[0].outcome_pending is False
    assert kept[0].outcome_event_hash == OUTCOME
    assert kept[0].decision_bytes == saved[0].decision_bytes
    assert SECRET.encode() in kept[0].decision_bytes


def test_local_update_failure_keeps_the_pending_row(tmp_path, monkeypatch):
    pending = PendingStore(tmp_path / "pending.sqlite")
    local = LocalStore(tmp_path / "local.sqlite")
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    pending.add(
        PendingOutcome(
            decision_event_hash=DECISION,
            result_sha256="12" * 32,
            success=True,
            tool_name="weather",
            recorded_at="2026-01-01T00:00:00Z",
            request_id="7",
        ),
        now=past,
    )

    def fail(*_args, **_kwargs):
        raise LocalFileError("nope")

    monkeypatch.setattr(local, "mark_outcome_accepted", fail)
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        flush_pending(pending, FakeLedger(), timeout=2, local=local)
    assert [item.decision_event_hash for item in pending.entries()] == [DECISION]
    assert missing_record_log() in stderr.getvalue()
    assert SECRET not in stderr.getvalue()


def test_a_missing_local_row_does_not_keep_the_pending_outcome(tmp_path):
    pending = PendingStore(tmp_path / "pending.sqlite")
    local = LocalStore(tmp_path / "local.sqlite")
    past = datetime.now(timezone.utc) - timedelta(hours=2)
    pending.add(
        PendingOutcome(
            decision_event_hash=DECISION,
            result_sha256="12" * 32,
            success=True,
            tool_name="weather",
            recorded_at="2026-01-01T00:00:00Z",
            request_id="7",
        ),
        now=past,
    )
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        flush_pending(pending, FakeLedger(), timeout=2, local=local)
    assert pending.entries() == []
    assert local.records() == []
    assert missing_record_log() not in stderr.getvalue()


def test_compare_reports_local_problems_and_asks_with_recomputed_hashes(tmp_path, monkeypatch):
    store = LocalStore(tmp_path / "local.sqlite")
    decision_bytes, outcome_bytes = _pair(store)
    checker = FakeCheck(True)
    assert compare_records(store.records(), checker, checker) == []
    assert [item["event_hash"] for item in checker.calls] == [DECISION, OUTCOME]
    assert [item["field"] for item in checker.calls] == ["tool_call_sha256", "result_sha256"]
    assert checker.calls[0]["digest"] == sha256_hex(decision_bytes)
    assert checker.calls[1]["digest"] == sha256_hex(outcome_bytes)
    assert checker.outcome_decision_calls == [
        {
            "agent_public_key": PUBLIC,
            "outcome_event_hash": OUTCOME,
            "decision_event_hash": DECISION,
        }
    ]
    assert SECRET not in json.dumps(checker.calls)
    assert SECRET not in json.dumps(checker.outcome_decision_calls)

    tampered = LocalStore(tmp_path / "tampered.sqlite")
    real = _decision_bytes(arguments={"password": SECRET})
    tampered.remember_decision(
        decision_event_hash=DECISION,
        agent_name="audifact-runtime",
        agent_public_key=PUBLIC,
        tool_name="weather",
        decision_bytes=real,
        tool_call_sha256="11" * 32,
    )
    asked = FakeCheck(True)
    problems = compare_records(tampered.records(), asked, asked)
    assert problems == [
        f"local content no longer matches its stored hash for decision {DECISION}",
        f"an outcome is missing from the local record for decision {DECISION}",
    ]
    assert asked.calls[0]["digest"] == sha256_hex(real)
    assert asked.calls[0]["digest"] != "11" * 32
    assert asked.outcome_decision_calls == []

    waiting = LocalStore(tmp_path / "waiting.sqlite")
    _pair(waiting, pending=True, outcome_event_hash=None)
    waiting_check = FakeCheck(True)
    waiting_problems = compare_records(waiting.records(), waiting_check, waiting_check)
    assert waiting_problems == [
        f"an outcome is still waiting to be sent for decision {DECISION}"
    ]
    assert [item["field"] for item in waiting_check.calls] == ["tool_call_sha256"]
    assert waiting_check.outcome_decision_calls == []
    waiting.close()
    monkeypatch.setenv("AUDIFACT_API_KEY", "org-key")
    monkeypatch.setenv("AUDIFACT_LOCAL_PATH", str(waiting.path))
    monkeypatch.setenv("AUDIFACT_BASE_URL", "http://127.0.0.1:9")

    class Resp:
        status_code = 200

        def json(self):
            return True

    monkeypatch.setattr("audifact_runtime.check.requests.post", lambda *args, **kwargs: Resp())
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        code = main(["compare"])
    assert code == 1
    assert stdout.getvalue() == (
        f"an outcome is still waiting to be sent for decision {DECISION}\n"
    )

    saved = LocalStore(tmp_path / "saved.sqlite")
    _pair(saved, outcome_decision=OTHER)
    saved_check = FakeCheck(True)
    saved_problems = compare_records(saved.records(), saved_check, saved_check)
    assert f"an outcome is saved with a different decision than {DECISION}" in saved_problems
    assert not any(line.startswith("the ledger records outcome") for line in saved_problems)

    shared = LocalStore(tmp_path / "shared.sqlite")
    _pair(shared, decision=DECISION)
    _pair(shared, decision=OTHER, outcome_event_hash=OUTCOME)
    shared_check = FakeCheck(True)
    shared_problems = compare_records(shared.records(), shared_check, shared_check)
    assert f"an outcome is saved with a different decision than {OTHER}" in shared_problems


def test_compare_ledger_answers(tmp_path):
    store = LocalStore(tmp_path / "local.sqlite")
    _pair(store)
    false_check = FakeCheck(False)
    false_problems = compare_records(store.records(), false_check, false_check)
    assert false_problems == [
        f"the ledger does not match decision {DECISION}",
        f"the ledger does not match outcome {OUTCOME}",
        f"the ledger records outcome {OUTCOME} with a different decision than {DECISION}",
    ]
    quiet_check = FakeCheck(None)
    quiet = compare_records(store.records(), quiet_check, quiet_check)
    assert quiet == [
        f"the ledger check did not answer for decision {DECISION}",
        f"the ledger check did not answer for outcome {OUTCOME}",
        f"the outcome decision check did not answer for outcome {OUTCOME}",
    ]
    raised_check = FakeCheck(RuntimeError(SECRET))
    raised = compare_records(store.records(), raised_check, raised_check)
    assert raised == quiet
    assert SECRET not in "\n".join(raised)

    bare = LocalStore(tmp_path / "bare.sqlite")
    _pair(bare, public=None)
    skipped = FakeCheck(True)
    unanswered = compare_records(bare.records(), skipped, skipped)
    assert unanswered == quiet
    assert skipped.calls == []
    assert skipped.outcome_decision_calls == []


def test_hash_check_request_has_only_the_four_fields(monkeypatch):
    seen = {}

    class Resp:
        status_code = 200

        def json(self):
            return True

    def fake_post(url, json=None, **kwargs):  # noqa: A002
        seen["url"] = url
        seen["json"] = json
        seen["headers"] = kwargs.get("headers") or {}
        return Resp()

    monkeypatch.setattr("audifact_runtime.check.requests.post", fake_post)
    checker = AudifactHashCheck(
        api_key="org-key",
        base_url="http://127.0.0.1:9",
        timeout=1,
    )
    assert checker.matches(
        agent_public_key=PUBLIC,
        event_hash=DECISION,
        field="tool_call_sha256",
        digest=OUTCOME,
    ) is True
    assert seen["url"] == "http://127.0.0.1:9/events/hash-check"
    assert set(seen["json"]) == {"agent_public_key", "event_hash", "field", "hash"}
    assert seen["json"]["hash"] == OUTCOME
    assert seen["headers"]["X-API-Key"] == "org-key"
    assert "X-Signature" not in seen["headers"]
    assert SECRET not in json.dumps(seen["json"])

    def refused(url, json=None, **kwargs):  # noqa: A002
        class Denied:
            status_code = 429

            def json(self):
                return {"code": "RATE_LIMIT_EXCEEDED", "hash": SECRET}

        return Denied()

    monkeypatch.setattr("audifact_runtime.check.requests.post", refused)
    assert checker.matches(
        agent_public_key=PUBLIC,
        event_hash=DECISION,
        field="result_sha256",
        digest=OUTCOME,
    ) is None

    def down(*_args, **_kwargs):
        raise requests.RequestException(SECRET)

    monkeypatch.setattr("audifact_runtime.check.requests.post", down)
    assert checker.matches(
        agent_public_key=PUBLIC,
        event_hash=DECISION,
        field="tool_call_sha256",
        digest=OUTCOME,
    ) is None


def test_outcome_decision_check_request_has_only_the_three_fields(monkeypatch):
    seen = {}

    class Resp:
        status_code = 200

        def json(self):
            return True

    def fake_post(url, json=None, **kwargs):  # noqa: A002
        seen["url"] = url
        seen["json"] = json
        seen["headers"] = kwargs.get("headers") or {}
        return Resp()

    monkeypatch.setattr("audifact_runtime.check.requests.post", fake_post)
    checker = AudifactOutcomeDecisionCheck(
        api_key="org-key",
        base_url="http://127.0.0.1:9",
        timeout=1,
    )
    assert checker.outcome_decision_matches(
        agent_public_key=PUBLIC,
        outcome_event_hash=OUTCOME,
        decision_event_hash=DECISION,
    ) is True
    assert seen["url"] == "http://127.0.0.1:9/events/outcome-decision-check"
    assert set(seen["json"]) == {
        "agent_public_key",
        "outcome_event_hash",
        "decision_event_hash",
    }
    assert "field" not in seen["json"]
    assert "hash" not in seen["json"]
    assert "agent_private_key" not in seen["json"]
    assert seen["headers"]["X-API-Key"] == "org-key"
    assert "X-Signature" not in seen["headers"]
    assert SECRET not in json.dumps(seen["json"])

    def refused(url, json=None, **kwargs):  # noqa: A002
        class Denied:
            status_code = 429

            def json(self):
                return {"decision_event_hash": OTHER, "secret": SECRET}

        return Denied()

    monkeypatch.setattr("audifact_runtime.check.requests.post", refused)
    assert checker.outcome_decision_matches(
        agent_public_key=PUBLIC,
        outcome_event_hash=OUTCOME,
        decision_event_hash=DECISION,
    ) is None

    def down(*_args, **_kwargs):
        raise requests.RequestException(SECRET)

    monkeypatch.setattr("audifact_runtime.check.requests.post", down)
    assert checker.outcome_decision_matches(
        agent_public_key=PUBLIC,
        outcome_event_hash=OUTCOME,
        decision_event_hash=DECISION,
    ) is None


def test_compare_fails_when_the_ledger_records_a_different_decision(tmp_path, monkeypatch):
    path = tmp_path / "local.sqlite"
    store = LocalStore(path)
    _pair(store)
    checker = FakeCheck(True, outcome_decision_answer=False)
    problems = compare_records(store.records(), checker, checker)
    assert problems == [
        f"the ledger records outcome {OUTCOME} with a different decision than {DECISION}"
    ]
    assert checker.outcome_decision_calls == [
        {
            "agent_public_key": PUBLIC,
            "outcome_event_hash": OUTCOME,
            "decision_event_hash": DECISION,
        }
    ]
    assert SECRET not in json.dumps(checker.outcome_decision_calls)
    assert "password" not in json.dumps(checker.outcome_decision_calls)

    quiet_decision = FakeCheck(True, outcome_decision_answer=None)
    assert compare_records(store.records(), quiet_decision, quiet_decision) == [
        f"the outcome decision check did not answer for outcome {OUTCOME}"
    ]
    raised_decision = FakeCheck(True, outcome_decision_answer=RuntimeError(SECRET))
    raised_lines = compare_records(store.records(), raised_decision, raised_decision)
    assert raised_lines == [
        f"the outcome decision check did not answer for outcome {OUTCOME}"
    ]
    assert SECRET not in "\n".join(raised_lines)

    decision_bytes = _decision_bytes()
    hash_only = LocalRecord(
        decision_event_hash=DECISION,
        outcome_event_hash=OUTCOME,
        outcome_pending=True,
        agent_name="audifact-runtime",
        tool_name="weather",
        decision_bytes=decision_bytes,
        outcome_bytes=None,
        tool_call_sha256=sha256_hex(decision_bytes),
        result_sha256=None,
        agent_public_key=PUBLIC,
        outcome_decision_event_hash=DECISION,
    )
    no_bytes = FakeCheck(True, outcome_decision_answer=False)
    no_bytes_lines = compare_records([hash_only], no_bytes, no_bytes)
    assert no_bytes.outcome_decision_calls == []
    assert not any(line.startswith("the ledger records outcome") for line in no_bytes_lines)

    store.close()
    monkeypatch.setenv("AUDIFACT_API_KEY", "org-key")
    monkeypatch.setenv("AUDIFACT_LOCAL_PATH", str(path))
    monkeypatch.setenv("AUDIFACT_BASE_URL", "http://127.0.0.1:9")
    posts = []

    def fake_post(url, json=None, **kwargs):  # noqa: A002
        posts.append({"url": url, "json": json, "headers": kwargs.get("headers") or {}})

        class Resp:
            status_code = 200

            def json(self):
                return not str(url).endswith("/events/outcome-decision-check")

        return Resp()

    monkeypatch.setattr("audifact_runtime.check.requests.post", fake_post)
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(["compare"])
    assert code == 1
    assert stdout.getvalue() == (
        f"the ledger records outcome {OUTCOME} with a different decision than {DECISION}\n"
    )
    assert SECRET not in stdout.getvalue()
    assert SECRET not in stderr.getvalue()
    outcome_decision_posts = [post for post in posts if post["url"].endswith("/events/outcome-decision-check")]
    hash_posts = [post for post in posts if post["url"].endswith("/events/hash-check")]
    assert len(outcome_decision_posts) == 1
    assert len(hash_posts) == 2
    assert outcome_decision_posts[0]["json"] == {
        "agent_public_key": PUBLIC,
        "outcome_event_hash": OUTCOME,
        "decision_event_hash": DECISION,
    }
    dumped = json.dumps(posts)
    assert SECRET not in dumped
    assert "Paris" not in dumped
    assert "password" not in dumped


def test_compare_command_exits_nonzero_and_does_not_upload_bytes(tmp_path, monkeypatch):
    path = tmp_path / "local.sqlite"
    monkeypatch.setenv("AUDIFACT_API_KEY", "org-key")
    monkeypatch.setenv("AUDIFACT_LOCAL_PATH", str(path))
    monkeypatch.setenv("AUDIFACT_BASE_URL", "http://127.0.0.1:9")
    posts = []

    def fake_post(url, json=None, **kwargs):  # noqa: A002
        posts.append({"url": url, "json": json, "headers": kwargs.get("headers") or {}})

        class Resp:
            status_code = 200

            def json(self):
                return False

        return Resp()

    monkeypatch.setattr("audifact_runtime.check.requests.post", fake_post)
    store = LocalStore(path)
    _pair(store)
    store.close()
    stdout = io.StringIO()
    stderr = io.StringIO()
    with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
        code = main(["compare"])
    assert code == 1
    report = stdout.getvalue()
    assert f"the ledger does not match decision {DECISION}" in report
    assert f"the ledger does not match outcome {OUTCOME}" in report
    assert SECRET not in report
    assert SECRET not in stderr.getvalue()
    assert posts
    assert f"the ledger records outcome {OUTCOME} with a different decision than {DECISION}" in report
    for post in posts:
        if post["url"].endswith("/events/outcome-decision-check"):
            assert set(post["json"]) == {
                "agent_public_key",
                "outcome_event_hash",
                "decision_event_hash",
            }
        else:
            assert post["url"].endswith("/events/hash-check")
            assert set(post["json"]) == {
                "agent_public_key",
                "event_hash",
                "field",
                "hash",
            }
        dumped = json.dumps(post["json"])
        assert SECRET not in dumped
        assert "password" not in dumped
        assert post["headers"].get("X-API-Key") == "org-key"
        assert "X-Signature" not in post["headers"]

    posts.clear()

    class Resp:
        status_code = 200

        def json(self):
            return True

    monkeypatch.setattr(
        "audifact_runtime.check.requests.post",
        lambda *args, **kwargs: Resp(),
    )
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        assert main(["compare"]) == 0
    assert stdout.getvalue() == ""


def test_compare_missing_file_does_not_create_one_or_upload(tmp_path, monkeypatch):
    path = tmp_path / "missing.sqlite"
    monkeypatch.setenv("AUDIFACT_API_KEY", "org-key")
    monkeypatch.setenv("AUDIFACT_LOCAL_PATH", str(path))
    monkeypatch.setenv("AUDIFACT_BASE_URL", "https://api.audifact.io")

    def boom(*_args, **_kwargs):
        raise AssertionError("compare uploaded")

    monkeypatch.setattr("audifact_runtime.check.requests.post", boom)
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        code = main(["compare"])
    assert code == 1
    assert missing_record_log() in stderr.getvalue()
    assert not path.exists()


def test_compare_without_an_api_key_does_not_read_the_network(monkeypatch):
    monkeypatch.delenv("AUDIFACT_API_KEY", raising=False)

    def boom(*_args, **_kwargs):
        raise AssertionError("compare uploaded")

    monkeypatch.setattr("audifact_runtime.check.requests.post", boom)
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        code = main(["compare"])
    assert code == 2
    assert "AUDIFACT_API_KEY" in stderr.getvalue()


def test_managed_response_stores_the_public_key_and_not_a_private_key(monkeypatch):
    seen = {}

    class Resp:
        status_code = 200
        text = "{}"

        def json(self):
            return {
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "content": [
                        {
                            "type": "text",
                            "text": json.dumps(
                                {
                                    "event_hash": DECISION,
                                    "agent_public_key": PUBLIC,
                                }
                            ),
                        }
                    ]
                },
            }

    def fake_post(url, data=None, **kwargs):
        seen["url"] = url
        seen["body"] = data
        seen["headers"] = kwargs.get("headers") or {}
        return Resp()

    monkeypatch.setattr("audifact_runtime.ledger.requests.post", fake_post)
    ledger = ManagedLedger(
        api_key="org-key",
        base_url="http://127.0.0.1:9",
        agent_name="box",
    )
    assert ledger.public_key is None
    assert (
        ledger.log_decision(
            tool_name="weather",
            label="weather",
            tool_call_sha256=DECISION,
            timeout=1,
        )
        == DECISION
    )
    assert ledger.public_key == PUBLIC
    body = seen["body"].decode()
    parsed = json.loads(body)
    assert parsed["params"]["name"] == "log_decision"
    assert "agent_private_key" not in body
    assert SECRET not in body
    assert PUBLIC not in body
    assert seen["headers"].get("X-API-Key") == "org-key"
    assert "X-Signature" not in seen["headers"]
    found = _agent_public_key_from_mcp(
        {"result": {"structuredContent": {"agent_public_key": "from-structured"}}}
    )
    assert found == "from-structured"


def test_decision_stays_pending_until_the_outcome_is_saved(tmp_path, monkeypatch):
    store = LocalStore(tmp_path / "local.sqlite")
    _remember(store)
    row = store.records()[0]
    assert isinstance(row, LocalRecord)
    assert row.outcome_pending is True
    assert row.outcome_bytes is None
    assert store.mark_outcome_accepted(DECISION, OUTCOME) is True
    still = store.records()[0]
    assert isinstance(still, LocalRecord)
    assert still.outcome_pending is True
    assert still.outcome_bytes is None
    assert still.outcome_event_hash is None

    def fail(*_args, **_kwargs):
        raise LocalFileError("nope")

    monkeypatch.setattr(store, "remember_outcome", fail)
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        result = gate_tool_call(
            "weather",
            {"password": SECRET},
            lambda: {"ok": True},
            ledger=FakeLedger(),
            timeout=2,
            local=store,
        )
    assert result.ran is True
    assert missing_record_log() in stderr.getvalue()
    assert SECRET not in stderr.getvalue()
    kept = store.records()[0]
    assert isinstance(kept, LocalRecord)
    assert kept.outcome_pending is True
    assert kept.outcome_bytes is None

    done = LocalStore(tmp_path / "done.sqlite")
    _remember(done, decision_event_hash=OTHER)
    _pair(done, decision=OTHER, pending=False)
    saved = done.records()[0]
    assert isinstance(saved, LocalRecord)
    assert saved.outcome_pending is False
    assert saved.outcome_bytes is not None


def test_compare_says_a_pending_row_with_no_outcome_is_missing(tmp_path, monkeypatch):
    path = tmp_path / "local.sqlite"
    store = LocalStore(path)
    _remember(store)
    row = store.records()[0]
    assert isinstance(row, LocalRecord)
    assert row.outcome_pending is True
    assert row.outcome_bytes is None
    store.close()
    missing_check = FakeCheck(True)
    problems = compare_records(LocalStore(path).records(), missing_check, missing_check)
    assert problems == [
        f"an outcome is missing from the local record for decision {DECISION}"
    ]
    assert missing_check.outcome_decision_calls == []
    assert not any("still waiting" in line for line in problems)

    monkeypatch.setenv("AUDIFACT_API_KEY", "org-key")
    monkeypatch.setenv("AUDIFACT_LOCAL_PATH", str(path))
    monkeypatch.setenv("AUDIFACT_BASE_URL", "http://127.0.0.1:9")

    class Resp:
        status_code = 200

        def json(self):
            return True

    monkeypatch.setattr("audifact_runtime.check.requests.post", lambda *args, **kwargs: Resp())
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        code = main(["compare"])
    assert code == 1
    report = stdout.getvalue()
    assert report == f"an outcome is missing from the local record for decision {DECISION}\n"
    assert "still waiting" not in report


def test_compare_reports_a_missing_outcome_that_is_not_pending(tmp_path, monkeypatch):
    path = tmp_path / "local.sqlite"
    store = LocalStore(path)
    _remember(store)
    store.close()
    conn = sqlite3.connect(path)
    conn.execute("UPDATE local_records SET outcome_pending = 0")
    conn.commit()
    conn.close()
    missing_check = FakeCheck(True)
    problems = compare_records(LocalStore(path).records(), missing_check, missing_check)
    assert problems == [
        f"an outcome is missing from the local record for decision {DECISION}"
    ]
    assert missing_check.outcome_decision_calls == []

    monkeypatch.setenv("AUDIFACT_API_KEY", "org-key")
    monkeypatch.setenv("AUDIFACT_LOCAL_PATH", str(path))
    monkeypatch.setenv("AUDIFACT_BASE_URL", "http://127.0.0.1:9")

    class Resp:
        status_code = 200

        def json(self):
            return True

    monkeypatch.setattr("audifact_runtime.check.requests.post", lambda *args, **kwargs: Resp())
    stdout = io.StringIO()
    with contextlib.redirect_stdout(stdout):
        code = main(["compare"])
    assert code == 1
    report = stdout.getvalue()
    assert f"an outcome is missing from the local record for decision {DECISION}" in report
    assert "still waiting" not in report


def test_compare_reports_a_row_it_cannot_read(tmp_path):
    path = tmp_path / "local.sqlite"
    store = LocalStore(path)
    _pair(store)
    _remember(store, decision_event_hash=OTHER)
    store.close()
    conn = sqlite3.connect(path)
    conn.execute(
        "UPDATE local_records SET tool_name = '' WHERE decision_event_hash = ?",
        (OTHER,),
    )
    conn.execute(
        """
        INSERT INTO local_records (
            decision_event_hash, outcome_pending, agent_name, tool_name,
            decision_bytes, tool_call_sha256
        ) VALUES ('', 1, 'audifact-runtime', 'weather', ?, ?)
        """,
        (b"{}", "ab" * 32),
    )
    conn.commit()
    conn.close()
    rows = LocalStore(path).records()
    checker = FakeCheck(True)
    problems = compare_records(rows, checker, checker)
    assert f"the local row {OTHER} could not be read" in problems
    assert any(
        line.startswith("the local row row ") and line.endswith(" could not be read")
        for line in problems
    )
    assert SECRET not in "\n".join(problems)
    asked = [item["event_hash"] for item in checker.calls]
    assert DECISION in asked
    assert OTHER not in asked
    assert "" not in asked
    assert [item["outcome_event_hash"] for item in checker.outcome_decision_calls] == [OUTCOME]
    assert any(isinstance(row, UnreadableLocalRow) and row.name == OTHER for row in rows)


def test_a_writer_waits_out_a_lock_and_keeps_the_row(tmp_path):
    path = tmp_path / "local.sqlite"
    store = LocalStore(path)
    _remember(store)
    store.close()
    holder = sqlite3.connect(path, timeout=5, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    reached = threading.Event()
    finished = threading.Event()
    errors = []

    def writer():
        other = LocalStore(path)
        reached.set()
        try:
            _remember(other, decision_event_hash=OTHER)
        except Exception as exc:  # noqa: BLE001
            errors.append(exc)
        finally:
            finished.set()

    thread = threading.Thread(target=writer)
    thread.start()
    try:
        assert reached.wait(2)
        time.sleep(0.4)
        assert not finished.is_set()
        holder.execute("COMMIT")
    finally:
        holder.close()
    assert finished.wait(5)
    thread.join(2)
    assert errors == []
    saved = [
        row.decision_event_hash
        for row in LocalStore(path).records()
        if isinstance(row, LocalRecord)
    ]
    assert OTHER in saved
    assert DECISION in saved


def test_a_locked_write_is_retried_and_the_tool_still_runs(tmp_path, monkeypatch):
    monkeypatch.setattr("audifact_runtime.local._BUSY_TIMEOUT_MS", 50)
    monkeypatch.setattr("audifact_runtime.local._WRITE_ATTEMPTS", 2)
    path = tmp_path / "local.sqlite"
    seed = LocalStore(path)
    _remember(seed, decision_event_hash="00" * 32)
    seed.close()
    connects = []
    real_connect = sqlite3.connect

    def counting(database, timeout=5.0, **kwargs):
        connects.append(timeout)
        return real_connect(database, timeout=timeout, **kwargs)

    monkeypatch.setattr("audifact_runtime.local.sqlite3.connect", counting)
    holder = sqlite3.connect(path, timeout=0.05, isolation_level=None)
    holder.execute("BEGIN IMMEDIATE")
    try:
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            result = gate_tool_call(
                "weather",
                {"password": SECRET},
                lambda: {"ok": True},
                ledger=FakeLedger(),
                timeout=2,
                local=LocalStore(path),
            )
    finally:
        holder.execute("COMMIT")
        holder.close()
    assert result.ran is True
    assert result.tool_result == {"ok": True}
    logged = stderr.getvalue()
    assert missing_record_log() in logged
    assert SECRET not in logged
    assert len(connects) >= 2
    kept = [
        row.decision_event_hash
        for row in LocalStore(path).records()
        if isinstance(row, LocalRecord)
    ]
    assert "00" * 32 in kept


def test_overlapping_processes_keep_every_local_row(tmp_path):
    path = tmp_path / "local.sqlite"
    store = LocalStore(path)
    _remember(store, decision_event_hash="00" * 32)
    store.close()
    script = """
import sys
from pathlib import Path
from audifact_runtime.local import LocalStore
store = LocalStore(Path(sys.argv[1]))
store.remember_decision(
    decision_event_hash=sys.argv[2],
    agent_name="audifact-runtime",
    agent_public_key="agent-public-key",
    tool_name="weather",
    decision_bytes=b"{}",
    tool_call_sha256="ab" * 32,
)
store.close()
"""
    hashes = [f"{index + 1:02x}" * 32 for index in range(4)]
    procs = [
        subprocess.Popen(
            [sys.executable, "-c", script, str(path), decision],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        for decision in hashes
    ]
    for proc in procs:
        _out, err = proc.communicate(timeout=30)
        assert proc.returncode == 0, err.decode()
    found = {
        row.decision_event_hash
        for row in LocalStore(path).records()
        if isinstance(row, LocalRecord)
    }
    assert set(hashes) <= found
    assert "00" * 32 in found
