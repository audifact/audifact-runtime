"""Local file of outcome receipts that Audifact has not accepted yet.

The file holds the decision event hash, the result hash, and whether the
tool succeeded. Tool name, time, and MCP request id are labels so a person
can tell which call it was. Arguments and result bodies are not stored.
"""

from __future__ import annotations

import fcntl
import json
import os
import threading
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


class PendingFileError(Exception):
    """The pending file could not be read or written. The message is safe."""


@dataclass(frozen=True)
class PendingOutcome:
    decision_event_hash: str
    result_sha256: str
    success: bool
    tool_name: str
    recorded_at: str
    request_id: str | None


def default_pending_path() -> Path:
    """Per-user file. It is outside the repo and outside the harness."""
    return Path.home() / ".local" / "state" / "audifact-runtime" / "pending.json"


def request_label(request_id: Any, limit: int = 80) -> str | None:
    """A short label for an MCP request id. Not a copy of the call."""
    if request_id is None:
        return None
    if isinstance(request_id, bool):
        text = "true" if request_id else "false"
    elif isinstance(request_id, int):
        text = str(request_id)
    elif isinstance(request_id, float):
        text = str(request_id)
    elif isinstance(request_id, str):
        text = request_id.strip()
    else:
        return None
    if not text:
        return None
    if len(text) <= limit:
        return text
    return text[: limit - 3] + "..."


def utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class PendingStore:
    """Append-only until Audifact accepts the outcome."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self._thread_lock = threading.Lock()

    def entries(self) -> list[PendingOutcome]:
        with self._locked() as found:
            return list(found)

    def add(self, entry: PendingOutcome) -> bool:
        """Save one outcome. Return False when that decision is already saved."""

        def mutate(found: list[PendingOutcome]) -> bool:
            if any(item.decision_event_hash == entry.decision_event_hash for item in found):
                return False
            found.append(entry)
            return True

        return bool(self._update(mutate))

    def remove(self, decision_event_hash: str) -> None:
        def mutate(found: list[PendingOutcome]) -> None:
            found[:] = [
                item for item in found if item.decision_event_hash != decision_event_hash
            ]

        self._update(mutate)

    def _update(self, mutate):
        with self._locked() as found:
            result = mutate(found)
            self._write(found)
            return result

    def _locked(self):
        return _FileLock(self)

    def _read(self) -> list[PendingOutcome]:
        if not self.path.exists():
            return []
        try:
            text = self.path.read_text(encoding="utf-8")
        except OSError:
            raise PendingFileError("Could not read the pending outcome file.") from None
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            raise PendingFileError("Could not read the pending outcome file.") from None
        if not isinstance(payload, dict) or payload.get("version") != 1:
            raise PendingFileError("Could not read the pending outcome file.")
        raw_items = payload.get("outcomes")
        if not isinstance(raw_items, list):
            raise PendingFileError("Could not read the pending outcome file.")
        entries: list[PendingOutcome] = []
        for item in raw_items:
            parsed = _parse_entry(item)
            if parsed is not None:
                entries.append(parsed)
        return entries

    def _write(self, entries: list[PendingOutcome]) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            temporary = self.path.with_suffix(self.path.suffix + ".tmp")
            body = {
                "version": 1,
                "outcomes": [_entry_dict(item) for item in entries],
            }
            temporary.write_text(
                json.dumps(body, indent=2, sort_keys=True) + "\n",
                encoding="utf-8",
            )
            os.replace(temporary, self.path)
        except OSError:
            raise PendingFileError("Could not write the pending outcome file.") from None


class _FileLock:
    def __init__(self, store: PendingStore):
        self._store = store
        self._lock_file = None
        self._held = False
        self._entries: list[PendingOutcome] = []

    def __enter__(self) -> list[PendingOutcome]:
        self._store._thread_lock.acquire()
        self._held = True
        try:
            self._store.path.parent.mkdir(parents=True, exist_ok=True)
            lock_path = Path(str(self._store.path) + ".lock")
            self._lock_file = open(lock_path, "a+", encoding="utf-8")
            fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_EX)
            self._entries = self._store._read()
            return self._entries
        except PendingFileError:
            self._release()
            raise
        except OSError:
            self._release()
            raise PendingFileError("Could not read the pending outcome file.") from None

    def __exit__(self, exc_type, exc, tb) -> None:
        self._release()

    def _release(self) -> None:
        if self._lock_file is not None:
            try:
                fcntl.flock(self._lock_file.fileno(), fcntl.LOCK_UN)
            finally:
                self._lock_file.close()
                self._lock_file = None
        if self._held:
            self._store._thread_lock.release()
            self._held = False


def _parse_entry(item: Any) -> PendingOutcome | None:
    if not isinstance(item, dict):
        return None
    decision = item.get("decision_event_hash")
    digest = item.get("result_sha256")
    tool_name = item.get("tool_name")
    recorded_at = item.get("recorded_at")
    if not all(isinstance(value, str) and value for value in (decision, digest, tool_name, recorded_at)):
        return None
    request_id = item.get("request_id")
    if request_id is not None and not isinstance(request_id, str):
        return None
    success = item.get("success")
    if not isinstance(success, bool):
        return None
    return PendingOutcome(
        decision_event_hash=decision,
        result_sha256=digest,
        success=success,
        tool_name=tool_name,
        recorded_at=recorded_at,
        request_id=request_id,
    )


def _entry_dict(entry: PendingOutcome) -> dict[str, Any]:
    return {
        "decision_event_hash": entry.decision_event_hash,
        "recorded_at": entry.recorded_at,
        "request_id": entry.request_id,
        "result_sha256": entry.result_sha256,
        "success": entry.success,
        "tool_name": entry.tool_name,
    }
