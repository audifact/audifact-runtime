"""Run a tool only after Audifact returns an event hash."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Any, Callable, Protocol

from audifact_runtime.errors import ReceiptError
from audifact_runtime.hashing import result_sha256, short_label, tool_call_sha256

DEFAULT_TIMEOUT_SECONDS = 10.0

DECISION_TIMEOUT = "Audifact timed out before a receipt. The tool was not run."
DECISION_ERROR = "Audifact returned an error before a receipt. The tool was not run."
DECISION_MISSING = "Audifact did not return an event_hash. The tool was not run."
ARGUMENTS_NOT_JSON = "Tool arguments are not JSON. The tool was not run."
OUTCOME_TIMEOUT = "Audifact timed out before the outcome receipt."
OUTCOME_ERROR = "Audifact did not accept the outcome receipt."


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


def _write_outcome(
    ledger: Ledger,
    *,
    decision_event_hash: str,
    hashed: str,
    success: bool,
    label: str,
    timeout: float,
) -> tuple[str | None, str | None]:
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
        return None, str(exc)
    except Exception:  # noqa: BLE001
        return None, OUTCOME_ERROR
    if not _hex64(outcome_hash):
        return None, OUTCOME_ERROR
    return str(outcome_hash), None


def gate_tool_call(
    tool_name: str,
    arguments: Any,
    invoke: Callable[[], Any],
    *,
    ledger: Ledger,
    timeout: float | None = None,
) -> GateResult:
    """Write a decision, run ``invoke`` only if Audifact returns an event hash, then write the outcome.

    ``timeout`` is how long to wait for the decision receipt, in seconds.
    A timeout, error, or rejection does not call ``invoke``.
    """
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

    try:
        tool_result = invoke()
    except Exception as exc:  # noqa: BLE001
        try:
            hashed = result_sha256({"error_type": type(exc).__name__})
        except TypeError:
            hashed = result_sha256({"error_type": "Exception"})
        outcome_hash, outcome_error = _write_outcome(
            ledger,
            decision_event_hash=decision_hash,
            hashed=hashed,
            success=False,
            label=label,
            timeout=wait,
        )
        return GateResult(
            ran=True,
            blocked=False,
            decision_event_hash=decision_hash,
            outcome_event_hash=outcome_hash,
            error="The tool failed.",
            outcome_error=outcome_error,
        )

    success = _tool_succeeded(tool_result)
    try:
        hashed = result_sha256(tool_result)
    except TypeError:
        success = False
        hashed = result_sha256({"error_type": "result_not_json"})

    outcome_hash, outcome_error = _write_outcome(
        ledger,
        decision_event_hash=decision_hash,
        hashed=hashed,
        success=success,
        label=label,
        timeout=wait,
    )
    return GateResult(
        ran=True,
        blocked=False,
        decision_event_hash=decision_hash,
        outcome_event_hash=outcome_hash,
        tool_result=tool_result,
        outcome_error=outcome_error,
    )
