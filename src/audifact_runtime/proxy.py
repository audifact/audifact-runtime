"""Forward MCP messages. Gate only tools/call."""

from __future__ import annotations

import json
import sys
from typing import Any, Protocol

from audifact_runtime.errors import ToolServerError
from audifact_runtime.gate import GateResult, Ledger, PendingFlusher, gate_tool_call
from audifact_runtime.local import LocalStore
from audifact_runtime.pending import PendingStore


class Upstream(Protocol):
    def exchange(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Send one JSON-RPC message and return the reply, or None for a notification."""


def rpc_error(req_id: Any, message: str, *, code: int = -32000) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "error": {"code": code, "message": message},
    }


def _is_tools_call(message: Any) -> bool:
    return isinstance(message, dict) and message.get("method") == "tools/call"


def contains_tools_call(message: Any) -> bool:
    if isinstance(message, list):
        return any(_is_tools_call(item) for item in message)
    return _is_tools_call(message)


def _reply_from_gate(message: dict[str, Any], result: GateResult) -> dict[str, Any] | None:
    req_id = message.get("id")
    has_id = "id" in message
    if result.blocked:
        if not has_id:
            return None
        return rpc_error(req_id, result.error or "Audifact did not return a receipt. The tool was not run.")
    if not has_id:
        return None
    if result.tool_result is not None:
        if isinstance(result.tool_result, dict):
            return result.tool_result
        return rpc_error(req_id, "The tool returned a response that was not JSON.")
    return rpc_error(req_id, result.error or "The tool call failed.")


def _ignored_tools_call(message: dict[str, Any]) -> str:
    """Log text for a tools/call that has no id. Arguments are not included."""
    params = message.get("params")
    name = params.get("name") if isinstance(params, dict) else None
    if isinstance(name, str) and name != "":
        return f'audifact-runtime: tools/call "{name}" with no id was ignored.'
    return "audifact-runtime: a tools/call with no id was ignored."


def proxy_one(
    message: dict[str, Any],
    upstream: Upstream,
    ledger: Ledger,
    *,
    timeout: float,
    pending: PendingStore | None = None,
    flusher: PendingFlusher | None = None,
    local: LocalStore | None = None,
    agent_name: str = "audifact-runtime",
) -> dict[str, Any] | None:
    """Forward one message. A tools/call runs only after a decision event hash."""
    if message.get("method") == "tools/call" and message.get("id") is None:
        # A notification gets no reply. Do not send it or record it.
        print(_ignored_tools_call(message), file=sys.stderr)
        return None
    if message.get("method") != "tools/call":
        return upstream.exchange(message)

    params = message.get("params") if isinstance(message.get("params"), dict) else {}
    tool_name = params.get("name")
    if not isinstance(tool_name, str) or not tool_name.strip():
        if "id" not in message:
            return None
        return rpc_error(message.get("id"), "tools/call is missing a tool name. The tool was not run.")
    arguments = params.get("arguments", {})

    def invoke() -> Any:
        return upstream.exchange(message)

    result = gate_tool_call(
        tool_name,
        arguments,
        invoke,
        ledger=ledger,
        timeout=timeout,
        pending=pending,
        request_id=message.get("id") if "id" in message else None,
        flusher=flusher,
        local=local,
        agent_name=agent_name,
    )
    # A saved outcome is already in the runtime log. Do not add a second
    # message for the harness after this reply is returned.
    if result.outcome_error and not result.outcome_pending:
        print(result.outcome_error, file=sys.stderr)
    return _reply_from_gate(message, result)


def proxy_message(
    message: Any,
    upstream: Upstream,
    ledger: Ledger,
    *,
    timeout: float,
    pending: PendingStore | None = None,
    flusher: PendingFlusher | None = None,
    local: LocalStore | None = None,
    agent_name: str = "audifact-runtime",
) -> Any:
    """Proxy one JSON-RPC message or a batch. Only tools/call is gated."""
    if isinstance(message, list):
        replies = []
        for item in message:
            if not isinstance(item, dict):
                continue
            try:
                reply = proxy_one(
                    item,
                    upstream,
                    ledger,
                    timeout=timeout,
                    pending=pending,
                    flusher=flusher,
                    local=local,
                    agent_name=agent_name,
                )
            except ToolServerError as exc:
                # One item's failed read must not drop the tool reply.
                if "id" not in item:
                    continue
                reply = rpc_error(item.get("id"), str(exc))
            if reply is not None:
                replies.append(reply)
        if not replies:
            return None
        return replies
    if not isinstance(message, dict):
        return rpc_error(None, "The MCP message was not a JSON object. The tool was not run.")
    return proxy_one(
        message,
        upstream,
        ledger,
        timeout=timeout,
        pending=pending,
        flusher=flusher,
        local=local,
        agent_name=agent_name,
    )


def encode_reply(reply: Any) -> bytes:
    return json.dumps(reply, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
