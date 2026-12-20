"""A missed outcome is saved, then sent later. The tool is not run again."""

import contextlib
import io
import json
import os
import re
import sqlite3
import stat
import threading
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from audifact_runtime.errors import ReceiptError
from audifact_runtime.gate import OUTCOME_ERROR, PendingFlusher, flush_pending, gate_tool_call
from audifact_runtime.hashing import result_sha256
from audifact_runtime.pending import PendingOutcome, PendingStore, _may_restrict, backoff_seconds
from audifact_runtime.proxy import proxy_message

TIME_LABEL = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")


class ScriptedLedger:
    def __init__(self, outcome_failures=0, refusal_code=None):
        self.outcome_failures = outcome_failures
        self.refusal_code = refusal_code
        self.decisions = []
        self.outcomes = []
        self.outcome_calls = 0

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
        self.outcome_calls += 1
        if self.outcome_failures > 0:
            self.outcome_failures -= 1
            if self.refusal_code:
                raise ReceiptError(
                    f"Audifact rejected the outcome ({self.refusal_code}).",
                    kind="rejected",
                    code=self.refusal_code,
                )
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


def _past():
    return datetime.now(timezone.utc) - timedelta(hours=1)


def _sample(decision="ab" * 32):
    return PendingOutcome(
        decision_event_hash=decision,
        result_sha256="cd" * 32,
        success=True,
        tool_name="weather",
        recorded_at="2026-01-01T00:00:00Z",
        request_id="7",
    )


def _database_text(path: Path) -> str:
    chunks = [path.read_bytes()]
    for suffix in ("-wal", "-shm", "-journal"):
        side = Path(str(path) + suffix)
        if side.exists():
            chunks.append(side.read_bytes())
    return b"".join(chunks).decode("utf-8", errors="replace")


def test_failed_outcome_returns_without_retry_and_flushes_later(tmp_path, monkeypatch):
    def slept(*_args, **_kwargs):
        raise AssertionError("the outcome path paused")

    monkeypatch.setattr(time, "sleep", slept)
    ledger = ScriptedLedger(outcome_failures=5)
    store = PendingStore(tmp_path / "state" / "pending.sqlite")
    ran = []
    arguments = {"password": "SUPERSECRETARG"}
    stderr = io.StringIO()
    started = time.monotonic()
    with contextlib.redirect_stderr(stderr):
        result = gate_tool_call(
            "weather",
            arguments,
            lambda: ran.append("ran") or {"token": "SUPERSECRETRESULT"},
            ledger=ledger,
            timeout=2,
            pending=store,
            request_id=42,
        )
    elapsed = time.monotonic() - started
    assert elapsed < 0.5
    assert ran == ["ran"]
    assert result.ran is True
    assert result.tool_result == {"token": "SUPERSECRETRESULT"}
    assert result.outcome_event_hash is None
    assert result.outcome_pending is True
    assert ledger.outcome_calls == 1
    assert ledger.outcomes == []
    saved = store.entries()
    assert len(saved) == 1
    assert saved[0].decision_event_hash == result.decision_event_hash
    assert saved[0].result_sha256 == result_sha256({"token": "SUPERSECRETRESULT"})
    assert saved[0].success is True
    assert saved[0].tool_name == "weather"
    assert saved[0].request_id == "42"
    assert TIME_LABEL.match(saved[0].recorded_at)
    assert saved[0].next_attempt_at > saved[0].recorded_at
    text = _database_text(store.path)
    assert "SUPERSECRETARG" not in text
    assert "SUPERSECRETRESULT" not in text
    log = stderr.getvalue()
    assert "outcome pending" in log
    assert result.decision_event_hash in log
    assert "SUPERSECRETARG" not in log
    assert "SUPERSECRETRESULT" not in log

    immediate = ScriptedLedger()
    flush_pending(store, immediate, timeout=2)
    assert immediate.outcome_calls == 0
    assert len(store.entries()) == 1

    later = ScriptedLedger()
    later_log = io.StringIO()
    with contextlib.redirect_stderr(later_log):
        flush_pending(
            store,
            later,
            timeout=2,
            now=datetime.now(timezone.utc) + timedelta(hours=1),
        )
    assert ran == ["ran"]
    assert later.decisions == []
    assert later.outcome_calls == 1
    assert len(later.outcomes) == 1
    assert later.outcomes[0]["decision_event_hash"] == result.decision_event_hash
    assert later.outcomes[0]["result_sha256"] == saved[0].result_sha256
    assert later.outcomes[0]["success"] is True
    assert later.outcomes[0]["label"] == "weather"
    assert "request_id" not in later.outcomes[0]
    assert "recorded_at" not in later.outcomes[0]
    assert store.entries() == []
    assert "wrote pending outcome" in later_log.getvalue()
    assert "SUPERSECRET" not in later_log.getvalue()


def test_flusher_thread_sends_a_due_row(tmp_path):
    store = PendingStore(tmp_path / "pending.sqlite")
    entry = _sample()
    assert store.add(entry, now=_past())
    ledger = ScriptedLedger()
    flusher = PendingFlusher(store, ledger, timeout=2, interval=0.05)
    flusher.pause()
    flusher.start()
    try:
        time.sleep(0.2)
        assert ledger.outcome_calls == 0
        assert ledger.decisions == []
        flusher.resume()
        deadline = time.monotonic() + 2
        while store.entries() and time.monotonic() < deadline:
            time.sleep(0.05)
    finally:
        flusher.stop()
    assert ledger.decisions == []
    assert ledger.outcome_calls == 1
    assert ledger.outcomes[0]["decision_event_hash"] == entry.decision_event_hash
    assert ledger.outcomes[0]["result_sha256"] == entry.result_sha256
    assert store.entries() == []


def test_in_flight_flush_does_not_delay_the_next_tool(tmp_path):
    store = PendingStore(tmp_path / "pending.sqlite")
    old = _sample("11" + ("ab" * 31))
    assert store.add(old, now=_past())
    ran = []

    class SlowFlush(ScriptedLedger):
        def __init__(self):
            super().__init__()
            self.entered = threading.Event()

        def log_outcome(self, *, decision_event_hash, result_sha256, success, label, timeout):
            if decision_event_hash == old.decision_event_hash:
                self.entered.set()
                time.sleep(1.0)
            return super().log_outcome(
                decision_event_hash=decision_event_hash,
                result_sha256=result_sha256,
                success=success,
                label=label,
                timeout=timeout,
            )

    ledger = SlowFlush()
    flusher = PendingFlusher(store, ledger, timeout=2, interval=0.05)
    flusher.start()
    try:
        assert ledger.entered.wait(2)

        def invoke():
            assert flusher.paused
            assert ledger.outcomes == []
            ran.append("ran")
            return {"ok": True}

        started = time.monotonic()
        result = gate_tool_call(
            "clock",
            {},
            invoke,
            ledger=ledger,
            timeout=2,
            pending=store,
            flusher=flusher,
        )
        elapsed = time.monotonic() - started
    finally:
        flusher.stop()
    assert elapsed < 0.7
    assert ran == ["ran"]
    assert result.tool_result == {"ok": True}
    assert result.outcome_event_hash == "cd" * 32


def test_failed_tool_outcome_is_written_later_without_running_again(tmp_path):
    ledger = ScriptedLedger(outcome_failures=1)
    store = PendingStore(tmp_path / "pending.sqlite")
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
    )
    assert result.error == "The tool failed."
    assert result.outcome_pending is True
    assert ledger.outcome_calls == 1
    saved = store.entries()[0]
    assert saved.success is False
    assert saved.result_sha256 == result_sha256({"error_type": "RuntimeError"})
    assert "SUPERSECRET" not in _database_text(store.path)

    later = ScriptedLedger()
    flush_pending(store, later, timeout=2, now=datetime.now(timezone.utc) + timedelta(hours=1))
    assert ran == ["ran"]
    assert later.decisions == []
    assert later.outcomes[0]["decision_event_hash"] == result.decision_event_hash
    assert later.outcomes[0]["success"] is False
    assert store.entries() == []


def test_next_gated_call_does_not_flush_pending(tmp_path):
    ledger = ScriptedLedger(outcome_failures=1)
    store = PendingStore(tmp_path / "pending.sqlite")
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
    )
    assert first == ["ran"]
    assert len(store.entries()) == 1
    assert ledger.outcome_calls == 1

    second_result = gate_tool_call(
        "clock",
        {},
        lambda: second.append("ran") or {"ok": True},
        ledger=ledger,
        timeout=2,
        pending=store,
        request_id=2,
    )
    assert second == ["ran"]
    assert second_result.ran is True
    assert second_result.outcome_pending is False
    saved = store.entries()
    assert len(saved) == 1
    assert saved[0].decision_event_hash == first_result.decision_event_hash
    assert saved[0].tool_name == "weather"
    assert [item["decision_event_hash"] for item in ledger.outcomes] == [
        second_result.decision_event_hash
    ]
    assert ledger.outcomes[0]["label"] == "clock"
    assert len(ledger.decisions) == 2


def test_already_recorded_removes_the_row(tmp_path):
    ledger = ScriptedLedger(outcome_failures=1)
    store = PendingStore(tmp_path / "pending.sqlite")
    ran = []
    result = gate_tool_call(
        "weather",
        {},
        lambda: ran.append("ran") or {"ok": True},
        ledger=ledger,
        timeout=2,
        pending=store,
    )
    assert len(store.entries()) == 1
    later = ScriptedLedger(outcome_failures=1, refusal_code="OUTCOME_ALREADY_RECORDED")
    log = io.StringIO()
    with contextlib.redirect_stderr(log):
        flush_pending(
            store,
            later,
            timeout=2,
            now=datetime.now(timezone.utc) + timedelta(hours=1),
        )
    assert ran == ["ran"]
    assert later.decisions == []
    assert later.outcomes == []
    assert later.outcome_calls == 1
    assert store.entries() == []
    assert "already on the ledger" in log.getvalue()
    assert "wrote pending outcome" not in log.getvalue()

    message_only = PendingStore(tmp_path / "other.sqlite")
    assert message_only.add(_sample(), now=_past())

    class MessageOnly(ScriptedLedger):
        def log_outcome(self, **kwargs):
            self.outcome_calls += 1
            raise ReceiptError(
                "Audifact rejected the outcome (OUTCOME_ALREADY_RECORDED).",
                kind="rejected",
            )

    quiet = MessageOnly()
    flush_pending(message_only, quiet, timeout=2, now=datetime.now(timezone.utc))
    assert quiet.outcome_calls == 1
    assert message_only.entries() == []


def test_refused_row_is_not_retried_immediately(tmp_path):
    ledger = ScriptedLedger(outcome_failures=1)
    store = PendingStore(tmp_path / "pending.sqlite")
    ran = []
    result = gate_tool_call(
        "weather",
        {},
        lambda: ran.append("ran") or {"ok": True},
        ledger=ledger,
        timeout=2,
        pending=store,
    )
    moment = datetime.now(timezone.utc) + timedelta(hours=1)
    refusing = ScriptedLedger(outcome_failures=5, refusal_code="NOPE")
    flush_pending(store, refusing, timeout=2, now=moment)
    assert refusing.outcome_calls == 1
    assert refusing.decisions == []
    assert refusing.outcomes == []
    assert store.entries()[0].decision_event_hash == result.decision_event_hash
    assert store.entries()[0].attempt_count == 2

    flush_pending(store, refusing, timeout=2, now=moment)
    assert refusing.outcome_calls == 1
    assert ran == ["ran"]

    flush_pending(
        store,
        refusing,
        timeout=2,
        now=moment + timedelta(seconds=backoff_seconds(2)),
    )
    assert refusing.outcome_calls == 2
    assert store.entries()[0].attempt_count == 3


def test_database_and_directory_are_owner_only(tmp_path):
    parent_mode = stat.S_IMODE(tmp_path.stat().st_mode)
    directory = tmp_path / "audifact-runtime"
    directory.mkdir()
    os.chmod(directory, 0o755)
    store = PendingStore(directory / "pending.sqlite")
    previous = os.umask(0o022)
    try:
        assert store.add(_sample())
        assert store.entries()
    finally:
        os.umask(previous)
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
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
    assert _may_restrict(directory) is True
    assert _may_restrict(Path("/tmp")) is False
    assert _may_restrict(Path.home()) is False


def test_database_operation_does_not_change_the_process_umask(tmp_path, monkeypatch):
    directory = tmp_path / "audifact-runtime"
    directory.mkdir()
    store = PendingStore(directory / "pending.sqlite")
    started = threading.Event()
    release = threading.Event()
    real_connect = sqlite3.connect

    def slow_connect(*args, **kwargs):
        started.set()
        assert release.wait(3)
        return real_connect(*args, **kwargs)

    monkeypatch.setattr("audifact_runtime.pending.sqlite3.connect", slow_connect)
    previous = os.umask(0o022)
    holder = {}

    def add():
        holder["added"] = store.add(_sample())

    worker = threading.Thread(target=add)
    worker.start()
    try:
        assert started.wait(3)
        side = tmp_path / "other.txt"
        descriptor = os.open(str(side), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o666)
        os.close(descriptor)
        # Ambient umask is 022, so this file is 0644. A process umask of 077
        # would have made it 0600.
        assert stat.S_IMODE(side.stat().st_mode) == 0o644
    finally:
        release.set()
        worker.join(3)
        os.umask(previous)
    assert not worker.is_alive()
    assert holder["added"] is True
    assert stat.S_IMODE(directory.stat().st_mode) == 0o700
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600
    for suffix in ("-wal", "-shm"):
        side_file = Path(str(store.path) + suffix)
        assert side_file.exists()
        assert stat.S_IMODE(side_file.stat().st_mode) == 0o600


def test_duplicate_decision_keeps_the_first_row(tmp_path):
    store = PendingStore(tmp_path / "pending.sqlite")
    first = _sample()
    assert store.add(first, now=_past())
    second = PendingOutcome(
        decision_event_hash=first.decision_event_hash,
        result_sha256="12" * 32,
        success=False,
        tool_name="other",
        recorded_at="2026-02-02T00:00:00Z",
        request_id="9",
    )
    assert store.add(second, now=_past()) is False
    saved = store.entries()
    assert len(saved) == 1
    assert saved[0].result_sha256 == first.result_sha256
    assert saved[0].tool_name == "weather"
    assert saved[0].request_id == "7"


def test_proxy_returns_the_tool_response_without_a_follow_up(tmp_path):
    ledger = ScriptedLedger(outcome_failures=2)
    store = PendingStore(tmp_path / "pending.sqlite")
    upstream = CountingUpstream()
    message = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "weather", "arguments": {"password": "SUPERSECRETARG"}},
    }
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        reply = proxy_message(message, upstream, ledger, timeout=2, pending=store)
    assert reply["result"]["content"][0]["text"] == "ok"
    assert "pending" not in json.dumps(reply)
    assert "event_hash" not in json.dumps(reply)
    assert len(upstream.calls) == 1
    assert ledger.outcome_calls == 1
    assert store.entries()[0].request_id == "7"
    assert "outcome pending" in stderr.getvalue()
    assert "SUPERSECRETARG" not in stderr.getvalue()

    later = ScriptedLedger()
    flush_pending(store, later, timeout=2, now=datetime.now(timezone.utc) + timedelta(hours=1))
    assert len(upstream.calls) == 1
    assert later.outcomes[0]["decision_event_hash"] == "01" + ("ab" * 31)
    assert store.entries() == []


def test_corrupt_pending_database_is_left_in_place(tmp_path):
    path = tmp_path / "pending.sqlite"
    path.write_text("SUPERSECRETFILE\n", encoding="utf-8")
    store = PendingStore(path)
    ledger = ScriptedLedger(outcome_failures=1)
    stderr = io.StringIO()
    with contextlib.redirect_stderr(stderr):
        flush_pending(store, ledger, timeout=2)
        result = gate_tool_call(
            "weather",
            {"password": "SUPERSECRETARG"},
            lambda: {"token": "SUPERSECRETRESULT"},
            ledger=ledger,
            timeout=2,
            pending=store,
        )
    assert path.read_text(encoding="utf-8") == "SUPERSECRETFILE\n"
    assert result.tool_result == {"token": "SUPERSECRETRESULT"}
    assert result.outcome_pending is False
    assert ledger.outcomes == []
    assert "could not read" in stderr.getvalue()
    assert "could not save" in stderr.getvalue()
    assert "SUPERSECRETFILE" not in stderr.getvalue()
    assert "SUPERSECRETARG" not in stderr.getvalue()
    assert "SUPERSECRETRESULT" not in stderr.getvalue()
