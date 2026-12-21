"""Run a tool only after Audifact returns an event hash."""

from __future__ import annotations

import sys
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any, Callable, Protocol

from audifact_runtime.errors import ReceiptError
from audifact_runtime.hashing import canonical_json_bytes, result_sha256, short_label, tool_call_sha256
from audifact_runtime.local import LocalFileError, LocalStore, missing_record_log
from audifact_runtime.pending import (
    PendingFileError,
    PendingOutcome,
    PendingStore,
    as_utc,
    backoff_seconds,
    format_utc,
    request_label,
    utc_now,
)

DEFAULT_TIMEOUT_SECONDS = 10.0
PENDING_FLUSH_INTERVAL_SECONDS = 30.0

DECISION_TIMEOUT = "Audifact timed out before a receipt. The tool was not run."
DECISION_ERROR = "Audifact returned an error before a receipt. The tool was not run."
DECISION_MISSING = "Audifact did not return an event_hash. The tool was not run."
ARGUMENTS_NOT_JSON = "Tool arguments are not JSON. The tool was not run."
OUTCOME_TIMEOUT = "Audifact timed out before the outcome receipt."
OUTCOME_ERROR = "Audifact did not accept the outcome receipt."
_ALREADY_RECORDED = "OUTCOME_ALREADY_RECORDED"


class Ledger(Protocol):
    def log_decision(
        self,
        *,
        tool_name: str,
        label: str,
        tool_call_sha256: str,
        timeout: float,
    ) -> str:
        """Return the decision event hash, or raise ReceiptError."""

    def log_outcome(
        self,
        *,
        decision_event_hash: str,
        result_sha256: str,
        success: bool,
        label: str,
        timeout: float,
    ) -> str:
        """Return the outcome event hash, or raise ReceiptError."""


@dataclass
class GateResult:
    """What the caller gets back from one gated tool call.

    ``blocked`` means the tool did not run. ``ran`` means ``invoke`` was called.
    ``error`` is a short reason with no argument or result body.
    """

    ran: bool
    blocked: bool
    decision_event_hash: str | None = None
    outcome_event_hash: str | None = None
    tool_result: Any = None
    error: str | None = None
    outcome_error: str | None = None
    outcome_pending: bool = False


def _hex64(value: object) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def _wait(fn: Callable[[], Any], timeout: float, *, on_timeout: str) -> Any:
    """Wait for ``fn``. On timeout, do not use a late reply."""
    if timeout <= 0:
        raise ReceiptError(on_timeout, kind="timeout")
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["value"] = fn()
        except Exception as exc:  # noqa: BLE001
            box["error"] = exc

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    thread.join(timeout)
    if thread.is_alive():
        raise ReceiptError(on_timeout, kind="timeout")
    if "error" in box:
        raise box["error"]
    return box.get("value")


def _tool_succeeded(result: Any) -> bool:
    if not isinstance(result, dict):
        return True
    if result.get("error"):
        return False
    inner = result.get("result")
    if isinstance(inner, dict) and inner.get("isError") is True:
        return False
    return True


def _already_recorded(code: str | None, message: str | None) -> bool:
    if code == _ALREADY_RECORDED:
        return True
    return bool(message and f"({_ALREADY_RECORDED})" in message)


def _write_outcome(
    ledger: Ledger,
    *,
    decision_event_hash: str,
    hashed: str,
    success: bool,
    label: str,
    timeout: float,
) -> tuple[str | None, str | None, str | None]:
    """One outcome write. Returns the event hash, a safe error, and a refusal code."""
    try:
        outcome_hash = _wait(
            lambda: ledger.log_outcome(
                decision_event_hash=decision_event_hash,
                result_sha256=hashed,
                success=success,
                label=label,
                timeout=timeout,
            ),
            timeout,
            on_timeout=OUTCOME_TIMEOUT,
        )
    except ReceiptError as exc:
        return None, str(exc), exc.code
    except Exception:  # noqa: BLE001
        return None, OUTCOME_ERROR, None
    if not _hex64(outcome_hash):
        return None, OUTCOME_ERROR, None
    return str(outcome_hash), None, None


def flush_pending(
    store: PendingStore,
    ledger: Ledger,
    *,
    timeout: float,
    now: datetime | None = None,
    should_continue: Callable[[], bool] | None = None,
    local: LocalStore | None = None,
) -> None:
    """Send saved outcomes that are due. Remove a row when Audifact already has it.

    This does not run a tool and does not write a new decision. One try per
    due row. A refusal leaves the row and waits longer before that row is tried
    again. ``OUTCOME_ALREADY_RECORDED`` removes the row.
    """
    if should_continue is not None and not should_continue():
        return
    moment = as_utc(now)
    try:
        entries = store.due(moment)
    except PendingFileError:
        print(
            "audifact-runtime: could not read the pending outcome database.",
            file=sys.stderr,
        )
        return
    for entry in entries:
        if should_continue is not None and not should_continue():
            return
        outcome_hash, outcome_error, code = _write_outcome(
            ledger,
            decision_event_hash=entry.decision_event_hash,
            hashed=entry.result_sha256,
            success=entry.success,
            label=entry.tool_name,
            timeout=timeout,
        )
        if outcome_hash or _already_recorded(code, outcome_error):
            if local is not None:
                try:
                    local.mark_outcome_accepted(entry.decision_event_hash, outcome_hash)
                except LocalFileError:
                    print(missing_record_log(), file=sys.stderr)
                    continue
            try:
                store.remove(entry.decision_event_hash)
            except PendingFileError:
                print(
                    "audifact-runtime: the outcome for decision "
                    f"{entry.decision_event_hash} is on the ledger, "
                    "but the pending database could not be updated.",
                    file=sys.stderr,
                )
                continue
            if outcome_hash:
                print(
                    "audifact-runtime: wrote pending outcome "
                    f"{outcome_hash} for decision {entry.decision_event_hash}",
                    file=sys.stderr,
                )
            else:
                print(
                    "audifact-runtime: pending outcome for decision "
                    f"{entry.decision_event_hash} is already on the ledger.",
                    file=sys.stderr,
                )
            continue
        new_count = entry.attempt_count + 1
        next_attempt_at = format_utc(
            moment + timedelta(seconds=backoff_seconds(new_count))
        )
        try:
            store.defer(
                entry.decision_event_hash,
                next_attempt_at=next_attempt_at,
                attempt_count=new_count,
            )
        except PendingFileError:
            print(
                "audifact-runtime: could not save the pending outcome.",
                file=sys.stderr,
            )
        detail = outcome_error or OUTCOME_ERROR
        print(
            "audifact-runtime: pending outcome for decision "
            f"{entry.decision_event_hash} was not accepted. {detail}",
            file=sys.stderr,
        )


class PendingFlusher:
    """Send saved outcomes on a timer. Pause does not wait for a send already in flight."""

    def __init__(
        self,
        store: PendingStore,
        ledger: Ledger,
        *,
        timeout: float,
        interval: float = PENDING_FLUSH_INTERVAL_SECONDS,
        local: LocalStore | None = None,
    ):
        self._store = store
        self._ledger = ledger
        self._timeout = timeout
        self._interval = interval
        self._local = local
        self._stop = threading.Event()
        self._pause_lock = threading.Lock()
        self._active = 0
        self._thread: threading.Thread | None = None

    @property
    def paused(self) -> bool:
        with self._pause_lock:
            return self._active > 0

    def start(self) -> None:
        if self._thread is not None:
            return
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run,
            name="audifact-pending-flush",
            daemon=True,
        )
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        thread = self._thread
        if thread is not None:
            thread.join(timeout=2.0)
        self._thread = None

    def pause(self) -> None:
        """Do not start another outcome write. Do not wait if one is already running.

        Each gated call takes one count. Overlapping calls stay paused until
        every one of them has resumed.
        """
        with self._pause_lock:
            self._active += 1

    def resume(self) -> None:
        with self._pause_lock:
            if self._active > 0:
                self._active -= 1

    def _can_continue(self) -> bool:
        return not self.paused and not self._stop.is_set()

    def _run(self) -> None:
        while not self._stop.is_set():
            if self._can_continue():
                try:
                    flush_pending(
                        self._store,
                        self._ledger,
                        timeout=self._timeout,
                        should_continue=self._can_continue,
                        local=self._local,
                    )
                except Exception:  # noqa: BLE001
                    print(
                        "audifact-runtime: could not send pending outcomes.",
                        file=sys.stderr,
                    )
            if self._stop.wait(self._interval):
                return


def _save_pending(
    store: PendingStore,
    *,
    decision_event_hash: str,
    hashed: str,
    success: bool,
    label: str,
    request_id: Any,
    outcome_error: str,
) -> bool:
    entry = PendingOutcome(
        decision_event_hash=decision_event_hash,
        result_sha256=hashed,
        success=success,
        tool_name=label,
        recorded_at=utc_now(),
        request_id=request_label(request_id),
    )
    try:
        store.add(entry)
    except PendingFileError:
        print("audifact-runtime: could not save the pending outcome.", file=sys.stderr)
        return False
    request = entry.request_id if entry.request_id is not None else "-"
    print(
        "audifact-runtime: outcome pending for decision "
        f"{decision_event_hash} tool {label} request {request}. {outcome_error}",
        file=sys.stderr,
    )
    return True


def _finish_outcome(
    ledger: Ledger,
    *,
    pending: PendingStore | None,
    decision_event_hash: str,
    hashed: str,
    success: bool,
    label: str,
    timeout: float,
    request_id: Any,
) -> tuple[str | None, str | None, bool]:
    """Try the outcome write once. On failure, save it and return."""
    outcome_hash, outcome_error, _code = _write_outcome(
        ledger,
        decision_event_hash=decision_event_hash,
        hashed=hashed,
        success=success,
        label=label,
        timeout=timeout,
    )
    if outcome_hash is not None or pending is None:
        return outcome_hash, outcome_error, False
    saved = _save_pending(
        pending,
        decision_event_hash=decision_event_hash,
        hashed=hashed,
        success=success,
        label=label,
        request_id=request_id,
        outcome_error=outcome_error or OUTCOME_ERROR,
    )
    return None, outcome_error, saved


def gate_tool_call(
    tool_name: str,
    arguments: Any,
    invoke: Callable[[], Any],
    *,
    ledger: Ledger,
    timeout: float | None = None,
    pending: PendingStore | None = None,
    request_id: Any = None,
    flusher: PendingFlusher | None = None,
    local: LocalStore | None = None,
    agent_name: str = "audifact-runtime",
) -> GateResult:
    """Write a decision, run ``invoke`` only if Audifact returns an event hash, then write the outcome.

    ``timeout`` is how long to wait for the decision receipt, in seconds.
    A timeout, error, or rejection does not call ``invoke``.

    The outcome write is one try. If it fails, the outcome is saved and the
    tool result is returned without a retry and without a pause. A background
    flush sends the saved outcome later. This call pauses that flush first so
    an older outcome cannot delay this one, and it does not wait for a send
    that has already started. Overlapping calls keep the flush paused until
    the last one finishes.
    """
    if flusher is not None:
        flusher.pause()
    try:
        return _gate_tool_call(
            tool_name,
            arguments,
            invoke,
            ledger=ledger,
            timeout=timeout,
            pending=pending,
            request_id=request_id,
            local=local,
            agent_name=agent_name,
        )
    finally:
        if flusher is not None:
            flusher.resume()


def _gate_tool_call(
    tool_name: str,
    arguments: Any,
    invoke: Callable[[], Any],
    *,
    ledger: Ledger,
    timeout: float | None,
    pending: PendingStore | None,
    request_id: Any,
    local: LocalStore | None,
    agent_name: str,
) -> GateResult:
    wait = DEFAULT_TIMEOUT_SECONDS if timeout is None else float(timeout)
    label = short_label(str(tool_name))

    try:
        digest = tool_call_sha256(str(tool_name), arguments)
    except TypeError:
        return GateResult(ran=False, blocked=True, error=ARGUMENTS_NOT_JSON)

    try:
        decision_hash = _wait(
            lambda: ledger.log_decision(
                tool_name=str(tool_name),
                label=label,
                tool_call_sha256=digest,
                timeout=wait,
            ),
            wait,
            on_timeout=DECISION_TIMEOUT,
        )
    except ReceiptError as exc:
        return GateResult(ran=False, blocked=True, error=str(exc))
    except Exception:  # noqa: BLE001
        return GateResult(ran=False, blocked=True, error=DECISION_ERROR)

    if not _hex64(decision_hash):
        return GateResult(ran=False, blocked=True, error=DECISION_MISSING)

    decision_hash = str(decision_hash)
    decision_payload = {"arguments": arguments, "tool": str(tool_name)}
    decision_bytes = canonical_json_bytes(decision_payload)
    _remember_decision(
        local,
        decision_event_hash=decision_hash,
        agent_name=agent_name,
        agent_public_key=_agent_public_key(ledger),
        tool_name=str(tool_name),
        decision_bytes=decision_bytes,
        tool_call_sha256=digest,
    )

    try:
        tool_result = invoke()
    except Exception as exc:  # noqa: BLE001
        try:
            outcome_payload = {"error_type": type(exc).__name__}
            hashed = result_sha256(outcome_payload)
        except TypeError:
            outcome_payload = {"error_type": "Exception"}
            hashed = result_sha256(outcome_payload)
        outcome_hash, outcome_error, outcome_pending = _finish_outcome(
            ledger,
            pending=pending,
            decision_event_hash=decision_hash,
            hashed=hashed,
            success=False,
            label=label,
            timeout=wait,
            request_id=request_id,
        )
        _remember_outcome(
            local,
            decision_event_hash=decision_hash,
            agent_name=agent_name,
            agent_public_key=_agent_public_key(ledger),
            tool_name=str(tool_name),
            decision_bytes=decision_bytes,
            tool_call_sha256=digest,
            outcome_payload=outcome_payload,
            result_sha256=hashed,
            outcome_event_hash=outcome_hash,
            outcome_pending=outcome_pending,
        )
        return GateResult(
            ran=True,
            blocked=False,
            decision_event_hash=decision_hash,
            outcome_event_hash=outcome_hash,
            error="The tool failed.",
            outcome_error=outcome_error,
            outcome_pending=outcome_pending,
        )

    success = _tool_succeeded(tool_result)
    try:
        outcome_payload = tool_result
        hashed = result_sha256(outcome_payload)
    except TypeError:
        success = False
        outcome_payload = {"error_type": "result_not_json"}
        hashed = result_sha256(outcome_payload)

    outcome_hash, outcome_error, outcome_pending = _finish_outcome(
        ledger,
        pending=pending,
        decision_event_hash=decision_hash,
        hashed=hashed,
        success=success,
        label=label,
        timeout=wait,
        request_id=request_id,
    )
    _remember_outcome(
        local,
        decision_event_hash=decision_hash,
        agent_name=agent_name,
        agent_public_key=_agent_public_key(ledger),
        tool_name=str(tool_name),
        decision_bytes=decision_bytes,
        tool_call_sha256=digest,
        outcome_payload=outcome_payload,
        result_sha256=hashed,
        outcome_event_hash=outcome_hash,
        outcome_pending=outcome_pending,
    )
    return GateResult(
        ran=True,
        blocked=False,
        decision_event_hash=decision_hash,
        outcome_event_hash=outcome_hash,
        tool_result=tool_result,
        outcome_error=outcome_error,
        outcome_pending=outcome_pending,
    )


def _agent_public_key(ledger: Ledger) -> str | None:
    value = getattr(ledger, "public_key", None)
    if isinstance(value, str) and value:
        return value
    return None


def _remember_decision(local: LocalStore | None, **fields: Any) -> None:
    if local is None:
        return
    try:
        local.remember_decision(**fields)
    except LocalFileError:
        print(missing_record_log(), file=sys.stderr)


def _remember_outcome(
    local: LocalStore | None,
    *,
    outcome_payload: Any,
    **fields: Any,
) -> None:
    if local is None:
        return
    try:
        fields["outcome_bytes"] = canonical_json_bytes(outcome_payload)
        fields["outcome_decision_event_hash"] = fields["decision_event_hash"]
        local.remember_outcome(**fields)
    except (LocalFileError, TypeError):
        print(missing_record_log(), file=sys.stderr)
