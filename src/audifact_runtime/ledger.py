"""Audifact writers.

Managed signing talks to MCP and sends only the API key. The server holds
the agent key. Client signing uses audifact-sdk 0.5.0 and an Ed25519 seed
file. The private key is never put on the event, in a log line, or in an
error message.
"""

from __future__ import annotations

import base64
import contextlib
import copy
import json
import os
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests
from audifact import AudifactClient

from audifact_runtime.errors import ReceiptError
from audifact_runtime.gate import DECISION_ERROR, DECISION_MISSING
from audifact_runtime.local import default_local_path
from audifact_runtime.pending import default_pending_path

MANAGED_DECISION_REJECTED = "Audifact rejected the decision ({code}). The tool was not run."


def _decision_body(*, label: str, tool_call_sha256: str, agent_name: str) -> dict[str, Any]:
    value = label[:200]
    return {
        "agent_name": agent_name,
        "decision_type": "tool_call",
        "decision_value": value,
        "decision_label": label,
        "context_json": {
            "tool_call_sha256": tool_call_sha256,
            "tool_name": label,
        },
    }


def _outcome_body(
    *,
    decision_event_hash: str,
    result_sha256: str,
    success: bool,
    label: str,
    agent_name: str,
) -> dict[str, Any]:
    status = "ok" if success else "error"
    return {
        "agent_name": agent_name,
        "decision_event_hash": decision_event_hash,
        "outcome_type": "tool_result",
        "outcome_value": 1.0 if success else 0.0,
        "outcome_label": "ok" if success else "failed",
        "output_json": {
            "result_sha256": result_sha256,
            "status": status,
            "tool_name": label,
        },
    }


def load_private_key_b64(path: str) -> str:
    """Read an SDK Ed25519 seed. Errors do not include the file contents."""
    try:
        text = Path(path).read_text(encoding="utf-8").strip()
    except OSError:
        raise ReceiptError(
            "Could not read the signing key file. The tool was not run.",
            kind="error",
        ) from None
    if not text:
        raise ReceiptError(
            "The signing key file is empty. The tool was not run.",
            kind="error",
        )
    try:
        raw = base64.b64decode(text, validate=True)
    except Exception:
        raise ReceiptError(
            "The signing key file is not a base64 Ed25519 seed. The tool was not run.",
            kind="error",
        ) from None
    if len(raw) != 32:
        raise ReceiptError(
            "The signing key file is not a 32-byte Ed25519 seed. The tool was not run.",
            kind="error",
        )
    return text


def _event_hash_from_mapping(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    event_hash = payload.get("event_hash")
    if isinstance(event_hash, str) and event_hash:
        return event_hash
    return None


def _tool_error_code(result: dict[str, Any]) -> str:
    """A refusal code from an MCP tool error. The message body is not copied."""
    structured = result.get("structuredContent")
    if isinstance(structured, dict):
        code = structured.get("code")
        if code not in (None, "") and not isinstance(code, (dict, list)):
            return _safe_code(code)
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if not isinstance(item, dict):
                continue
            text = item.get("text")
            if not isinstance(text, str):
                continue
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                parsed = None
            if isinstance(parsed, dict):
                code = parsed.get("code")
                if code not in (None, "") and not isinstance(code, (dict, list)):
                    return _safe_code(code)
            head, sep, _rest = text.partition(":")
            token = head.strip()
            if (
                sep
                and token.isascii()
                and token
                and all(ch.isupper() or ch.isdigit() or ch == "_" for ch in token)
            ):
                return _safe_code(token)
    return "REJECTED"


def _agent_public_key_from_mcp(envelope: Any) -> str | None:
    """The public key Audifact already returns. Not a private key."""
    if not isinstance(envelope, dict):
        return None
    found = _public_key_from_mapping(envelope.get("result"))
    if found:
        return found
    return _public_key_from_mapping(envelope)


def _public_key_from_mapping(payload: Any) -> str | None:
    if not isinstance(payload, dict):
        return None
    direct = payload.get("agent_public_key")
    if isinstance(direct, str) and direct:
        return direct
    structured = payload.get("structuredContent")
    if isinstance(structured, dict):
        key = structured.get("agent_public_key")
        if isinstance(key, str) and key:
            return key
    content = payload.get("content")
    if isinstance(content, list):
        for item in content:
            if not isinstance(item, dict):
                continue
            text = item.get("text")
            if not isinstance(text, str):
                continue
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                key = parsed.get("agent_public_key")
                if isinstance(key, str) and key:
                    return key
    return None


def _event_hash_from_mcp(envelope: Any) -> str:
    if not isinstance(envelope, dict):
        raise ReceiptError(DECISION_MISSING, kind="rejected")
    if envelope.get("error"):
        code = "REJECTED"
        err = envelope["error"]
        if isinstance(err, dict) and isinstance(err.get("code"), (str, int)):
            code = _safe_code(err["code"])
        raise ReceiptError(
            MANAGED_DECISION_REJECTED.format(code=code),
            kind="rejected",
            code=code,
        )
    result = envelope.get("result")
    if not isinstance(result, dict):
        raise ReceiptError(DECISION_MISSING, kind="rejected")
    if result.get("isError") is True:
        code = _tool_error_code(result)
        raise ReceiptError(
            MANAGED_DECISION_REJECTED.format(code=code),
            kind="rejected",
            code=code,
        )
    structured = result.get("structuredContent")
    found = _event_hash_from_mapping(structured)
    if found:
        return found
    content = result.get("content")
    if isinstance(content, list):
        for item in content:
            if not isinstance(item, dict):
                continue
            text = item.get("text")
            if not isinstance(text, str):
                continue
            try:
                parsed = json.loads(text)
            except json.JSONDecodeError:
                continue
            found = _event_hash_from_mapping(parsed)
            if found:
                return found
    direct = _event_hash_from_mapping(result)
    if direct:
        return direct
    raise ReceiptError(DECISION_MISSING, kind="rejected")


def _safe_code(value: object) -> str:
    """Keep a short status code. Drop anything that could be a copied body."""
    text = str(value)
    cleaned = []
    for ch in text:
        if ch.isalnum() or ch in "-_.":
            cleaned.append(ch)
        else:
            cleaned.append("_")
    code = "".join(cleaned).strip("_")[:80]
    return code or "REJECTED"


def _code_from_http(body: str) -> str:
    try:
        parsed = json.loads(body)
    except json.JSONDecodeError:
        return "HTTP_ERROR"
    if not isinstance(parsed, dict):
        return "HTTP_ERROR"
    detail = parsed.get("detail", parsed)
    if isinstance(detail, dict) and detail.get("code"):
        return _safe_code(detail["code"])
    error = parsed.get("error")
    if isinstance(error, dict):
        data = error.get("data")
        if isinstance(data, dict) and data.get("code"):
            return _safe_code(data["code"])
        if error.get("code") is not None and not isinstance(error.get("code"), (dict, list)):
            return _safe_code(error["code"])
    return "HTTP_ERROR"


class ManagedLedger:
    """API key only. Audifact signs with the managed agent key."""

    def __init__(self, *, api_key: str, base_url: str, agent_name: str):
        if not api_key:
            raise ReceiptError("AUDIFACT_API_KEY is not set. The tool was not run.", kind="error")
        self._api_key = api_key
        self._url = base_url.rstrip("/") + "/mcp"
        self._agent_name = agent_name
        self._public_key: str | None = None

    @property
    def public_key(self) -> str | None:
        return self._public_key

    def _call(self, name: str, arguments: dict[str, Any], timeout: float) -> str:
        envelope = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
        body = json.dumps(envelope, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "X-API-Key": self._api_key,
        }
        try:
            response = requests.post(
                self._url,
                data=body,
                headers=headers,
                timeout=timeout,
                allow_redirects=False,
            )
        except requests.Timeout:
            raise ReceiptError(
                "Audifact timed out before a receipt. The tool was not run.",
                kind="timeout",
            ) from None
        except requests.RequestException:
            raise ReceiptError(DECISION_ERROR, kind="error") from None

        text = response.text
        if response.status_code >= 400:
            code = _code_from_http(text)
            raise ReceiptError(
                MANAGED_DECISION_REJECTED.format(code=code),
                kind="rejected",
                code=code,
            )
        try:
            parsed = response.json()
        except ValueError:
            raise ReceiptError(DECISION_ERROR, kind="error") from None
        public_key = _agent_public_key_from_mcp(parsed)
        if public_key:
            self._public_key = public_key
        return _event_hash_from_mcp(parsed)

    def log_decision(
        self,
        *,
        tool_name: str,
        label: str,
        tool_call_sha256: str,
        timeout: float,
    ) -> str:
        del tool_name
        return self._call(
            "log_decision",
            _decision_body(
                label=label,
                tool_call_sha256=tool_call_sha256,
                agent_name=self._agent_name,
            ),
            timeout,
        )

    def log_outcome(
        self,
        *,
        decision_event_hash: str,
        result_sha256: str,
        success: bool,
        label: str,
        timeout: float,
    ) -> str:
        try:
            return self._call(
                "log_outcome",
                _outcome_body(
                    decision_event_hash=decision_event_hash,
                    result_sha256=result_sha256,
                    success=success,
                    label=label,
                    agent_name=self._agent_name,
                ),
                timeout,
            )
        except ReceiptError as exc:
            if exc.kind == "timeout":
                raise ReceiptError(
                    "Audifact timed out before the outcome receipt.",
                    kind="timeout",
                ) from None
            if exc.kind == "rejected":
                code = exc.code or "REJECTED"
                raise ReceiptError(
                    f"Audifact rejected the outcome ({code}).",
                    kind="rejected",
                    code=code,
                ) from None
            raise


class ClientLedger:
    """Sign each decision and outcome with the caller's Ed25519 seed."""

    def __init__(
        self,
        *,
        api_key: str,
        base_url: str,
        agent_name: str,
        private_key_b64: str,
        timeout: float,
    ):
        if not api_key:
            raise ReceiptError("AUDIFACT_API_KEY is not set. The tool was not run.", kind="error")
        # The SDK prints its base URL on construction. Keep that off the MCP stdout.
        with contextlib.redirect_stdout(sys.stderr):
            self._client = AudifactClient(
                private_key_b64=private_key_b64,
                base_url=base_url,
                api_key=api_key,
                timeout=timeout,
                debug=False,
            )
        self._default_timeout = float(timeout)
        self._clients: dict[float, AudifactClient] = {}
        self._clients_lock = threading.Lock()
        self._agent_name = agent_name
        self._public_key = self._client.public_key
        self._registered = False

    @property
    def public_key(self) -> str:
        return self._public_key

    def register_agent(self) -> str:
        """Register this key's public key under the agent name."""
        with contextlib.redirect_stdout(sys.stderr):
            agent_id = self._client.ensure_agent(self._agent_name)
        self._registered = True
        return str(agent_id)

    def _ensure_registered(self, *, outcome: bool = False) -> None:
        if self._registered:
            return
        try:
            self.register_agent()
        except Exception as exc:
            _raise_sdk(exc, outcome=outcome)

    def _borrow(self, timeout: float) -> AudifactClient:
        """A client for this timeout. The shared client's timeout stays put.

        The SDK reads ``timeout`` from the client at send time. A second
        client carries a different timeout so a flush and a gated call can
        both be in flight.
        """
        timeout = float(timeout)
        if timeout == self._default_timeout:
            return self._client
        with self._clients_lock:
            client = self._clients.get(timeout)
            if client is None:
                client = copy.copy(self._client)
                client.timeout = timeout
                client.session = requests.Session()
                client.session.headers["Connection"] = "close"
                api_key = self._client.session.headers.get("X-API-Key")
                if api_key:
                    client.session.headers["X-API-Key"] = api_key
                client._org_cache = None
                self._clients[timeout] = client
            cache = self._client._agent_id_cache
            if cache is not None:
                client._agent_id_cache = cache
            return client

    def log_decision(
        self,
        *,
        tool_name: str,
        label: str,
        tool_call_sha256: str,
        timeout: float,
    ) -> str:
        del tool_name
        self._ensure_registered()
        client = self._borrow(timeout)
        fields = _decision_body(
            label=label,
            tool_call_sha256=tool_call_sha256,
            agent_name=self._agent_name,
        )
        fields.pop("agent_name", None)
        try:
            with contextlib.redirect_stdout(sys.stderr):
                result = client.log_decision(**fields)
        except Exception as exc:
            _raise_sdk(exc)
        event_hash = _event_hash_from_mapping(result)
        if not event_hash:
            raise ReceiptError(DECISION_MISSING, kind="rejected")
        return event_hash

    def log_outcome(
        self,
        *,
        decision_event_hash: str,
        result_sha256: str,
        success: bool,
        label: str,
        timeout: float,
    ) -> str:
        self._ensure_registered(outcome=True)
        client = self._borrow(timeout)
        fields = _outcome_body(
            decision_event_hash=decision_event_hash,
            result_sha256=result_sha256,
            success=success,
            label=label,
            agent_name=self._agent_name,
        )
        fields.pop("agent_name", None)
        try:
            with contextlib.redirect_stdout(sys.stderr):
                result = client.log_outcome(**fields)
        except Exception as exc:
            _raise_sdk(exc, outcome=True)
        event_hash = _event_hash_from_mapping(result)
        if not event_hash:
            raise ReceiptError(
                "Audifact did not return an outcome event_hash.",
                kind="rejected",
            )
        return event_hash


def _raise_sdk(exc: Exception, *, outcome: bool = False) -> None:
    """Translate an SDK failure without copying a response body that may echo input."""
    from audifact import AudifactError

    if isinstance(exc, requests.Timeout):
        message = (
            "Audifact timed out before the outcome receipt."
            if outcome
            else "Audifact timed out before a receipt. The tool was not run."
        )
        raise ReceiptError(message, kind="timeout") from None
    if isinstance(exc, AudifactError):
        code = _safe_code(exc.code or "REJECTED")
        if outcome:
            raise ReceiptError(
                f"Audifact rejected the outcome ({code}).",
                kind="rejected",
                code=code,
            ) from None
        raise ReceiptError(
            MANAGED_DECISION_REJECTED.format(code=code),
            kind="rejected",
            code=code,
        ) from None
    if isinstance(exc, ReceiptError):
        raise exc
    if outcome:
        raise ReceiptError("Audifact did not accept the outcome receipt.", kind="error") from None
    raise ReceiptError(DECISION_ERROR, kind="error") from None


@dataclass(frozen=True)
class RuntimeConfig:
    api_key: str
    base_url: str
    private_key_path: str | None
    timeout: float
    agent_name: str
    pending_path: str | None = None
    local_path: str | None = None


def config_from_env(environ: dict[str, str] | None = None) -> RuntimeConfig:
    env = os.environ if environ is None else environ
    api_key = (env.get("AUDIFACT_API_KEY") or "").strip()
    if not api_key:
        raise ReceiptError("AUDIFACT_API_KEY is not set. The tool was not run.", kind="error")
    base_url = (env.get("AUDIFACT_BASE_URL") or "https://api.audifact.io").strip()
    key_path = (env.get("AUDIFACT_PRIVATE_KEY_PATH") or "").strip() or None
    raw_timeout = (env.get("AUDIFACT_TIMEOUT") or "").strip()
    if raw_timeout:
        try:
            timeout = float(raw_timeout)
        except ValueError:
            raise ReceiptError(
                "AUDIFACT_TIMEOUT is not a number of seconds. The tool was not run.",
                kind="error",
            ) from None
    else:
        timeout = 10.0
    if timeout <= 0:
        raise ReceiptError(
            "AUDIFACT_TIMEOUT must be greater than zero. The tool was not run.",
            kind="error",
        )
    agent_name = (env.get("AUDIFACT_AGENT_NAME") or "audifact-runtime").strip() or "audifact-runtime"
    pending_raw = (env.get("AUDIFACT_PENDING_PATH") or "").strip()
    if pending_raw:
        pending_path = str(Path(pending_raw).expanduser())
    else:
        pending_path = str(default_pending_path())
    local_raw = (env.get("AUDIFACT_LOCAL_PATH") or "").strip()
    if local_raw:
        local_path = str(Path(local_raw).expanduser())
    else:
        local_path = str(default_local_path())
    return RuntimeConfig(
        api_key=api_key,
        base_url=base_url.rstrip("/"),
        private_key_path=key_path,
        timeout=timeout,
        agent_name=agent_name,
        pending_path=pending_path,
        local_path=local_path,
    )


def open_ledger(config: RuntimeConfig):
    if config.private_key_path:
        private_key_b64 = load_private_key_b64(config.private_key_path)
        return ClientLedger(
            api_key=config.api_key,
            base_url=config.base_url,
            agent_name=config.agent_name,
            private_key_b64=private_key_b64,
            timeout=config.timeout,
        )
    return ManagedLedger(
        api_key=config.api_key,
        base_url=config.base_url,
        agent_name=config.agent_name,
    )
