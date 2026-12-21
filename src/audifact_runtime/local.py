"""Owner-only second record of gated tool calls.

Pending rows are removed after Audifact accepts the outcome, so they cannot
be this record. The canonical bytes stay in this file. They are not sent
to Audifact.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class LocalFileError(Exception):
    """The local record could not be read or written. The message is safe."""


_SHARED_DIRECTORIES = (
    Path("/"),
    Path("/tmp"),
    Path("/var/tmp"),
    Path("/dev/shm"),
    Path("/home"),
)

_SQLITE_HEADER = b"SQLite format 3\x00"

_MISSING = "the local record is missing."

# Well above the old 200 ms wait, so overlapping processes can finish a write.
_BUSY_TIMEOUT_MS = 5000
_WRITE_ATTEMPTS = 3


@dataclass(frozen=True)
class UnreadableLocalRow:
    """A row compare must report. The name is the decision hash, or the row id."""

    name: str


@dataclass(frozen=True)
class LocalRecord:
    decision_event_hash: str
    outcome_event_hash: str | None
    outcome_pending: bool
    agent_name: str
    tool_name: str
    decision_bytes: bytes
    outcome_bytes: bytes | None
    tool_call_sha256: str
    result_sha256: str | None
    agent_public_key: str | None
    outcome_decision_event_hash: str | None


def default_local_path() -> Path:
    """Per-user second record. It is not the pending outcome database."""
    return Path.home() / ".local" / "state" / "audifact-runtime" / "local.sqlite"


def missing_record_log() -> str:
    return f"audifact-runtime: {_MISSING}"


class LocalStore:
    """One SQLite row per decision that received an event hash."""

    def __init__(self, path: Path):
        self.path = Path(path).expanduser()
        if not self.path.is_absolute():
            self.path = Path.cwd() / self.path
        self._thread_lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None

    def close(self) -> None:
        if not self._thread_lock.acquire(timeout=1):
            return
        try:
            self._drop_connection()
        finally:
            self._thread_lock.release()

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            return

    def records(self) -> list[LocalRecord | UnreadableLocalRow]:
        def work(conn: sqlite3.Connection) -> list[LocalRecord | UnreadableLocalRow]:
            rows = conn.execute(
                """
                SELECT rowid, decision_event_hash, outcome_event_hash, outcome_pending,
                       agent_name, tool_name, decision_bytes, outcome_bytes,
                       tool_call_sha256, result_sha256, agent_public_key,
                       outcome_decision_event_hash
                FROM local_records
                ORDER BY decision_event_hash
                """
            ).fetchall()
            return [_read_row(row) for row in rows]

        return self._run(work)

    def remember_decision(
        self,
        *,
        decision_event_hash: str,
        agent_name: str,
        agent_public_key: str | None,
        tool_name: str,
        decision_bytes: bytes,
        tool_call_sha256: str,
    ) -> None:
        """Save the decision. The first row for that hash stays."""

        def work(conn: sqlite3.Connection) -> None:
            found = conn.execute(
                "SELECT agent_public_key FROM local_records WHERE decision_event_hash = ?",
                (decision_event_hash,),
            ).fetchone()
            if found is None:
                conn.execute(
                    """
                    INSERT INTO local_records (
                        decision_event_hash, outcome_event_hash, outcome_pending,
                        agent_name, tool_name, decision_bytes, outcome_bytes,
                        tool_call_sha256, result_sha256, agent_public_key,
                        outcome_decision_event_hash
                    ) VALUES (?, NULL, 1, ?, ?, ?, NULL, ?, NULL, ?, NULL)
                    """,
                    (
                        decision_event_hash,
                        agent_name,
                        tool_name,
                        decision_bytes,
                        tool_call_sha256,
                        agent_public_key,
                    ),
                )
                return
            if found[0] in (None, "") and agent_public_key:
                conn.execute(
                    """
                    UPDATE local_records
                    SET agent_public_key = ?
                    WHERE decision_event_hash = ?
                    """,
                    (agent_public_key, decision_event_hash),
                )

        self._run(work)

    def remember_outcome(
        self,
        *,
        decision_event_hash: str,
        agent_name: str,
        agent_public_key: str | None,
        tool_name: str,
        decision_bytes: bytes,
        tool_call_sha256: str,
        outcome_bytes: bytes,
        result_sha256: str,
        outcome_event_hash: str | None,
        outcome_pending: bool,
        outcome_decision_event_hash: str,
    ) -> None:
        """Save the outcome bytes on the decision row. Insert the row if it is missing."""

        def work(conn: sqlite3.Connection) -> None:
            found = conn.execute(
                "SELECT 1 FROM local_records WHERE decision_event_hash = ?",
                (decision_event_hash,),
            ).fetchone()
            if found is None:
                conn.execute(
                    """
                    INSERT INTO local_records (
                        decision_event_hash, outcome_event_hash, outcome_pending,
                        agent_name, tool_name, decision_bytes, outcome_bytes,
                        tool_call_sha256, result_sha256, agent_public_key,
                        outcome_decision_event_hash
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        decision_event_hash,
                        outcome_event_hash,
                        1 if outcome_pending else 0,
                        agent_name,
                        tool_name,
                        decision_bytes,
                        outcome_bytes,
                        tool_call_sha256,
                        result_sha256,
                        agent_public_key,
                        outcome_decision_event_hash,
                    ),
                )
                return
            conn.execute(
                """
                UPDATE local_records
                SET outcome_event_hash = ?,
                    outcome_pending = ?,
                    outcome_bytes = ?,
                    result_sha256 = ?,
                    outcome_decision_event_hash = ?,
                    agent_public_key = COALESCE(agent_public_key, ?)
                WHERE decision_event_hash = ?
                """,
                (
                    outcome_event_hash,
                    1 if outcome_pending else 0,
                    outcome_bytes,
                    result_sha256,
                    outcome_decision_event_hash,
                    agent_public_key,
                    decision_event_hash,
                ),
            )

        self._run(work)

    def mark_outcome_accepted(
        self,
        decision_event_hash: str,
        outcome_event_hash: str | None,
    ) -> bool:
        """Clear the pending flag only when the outcome bytes are already stored."""

        def work(conn: sqlite3.Connection) -> bool:
            found = conn.execute(
                """
                SELECT outcome_event_hash, outcome_bytes
                FROM local_records
                WHERE decision_event_hash = ?
                """,
                (decision_event_hash,),
            ).fetchone()
            if found is None:
                return False
            if found[1] is None:
                return True
            kept = outcome_event_hash or found[0]
            conn.execute(
                """
                UPDATE local_records
                SET outcome_pending = 0,
                    outcome_event_hash = ?
                WHERE decision_event_hash = ?
                """,
                (kept, decision_event_hash),
            )
            return True

        return bool(self._run(work))

    def _run(self, work):
        with self._thread_lock:
            for attempt in range(_WRITE_ATTEMPTS):
                try:
                    return self._run_once(work)
                except sqlite3.OperationalError:
                    self._rollback()
                    self._drop_connection()
                    if attempt + 1 == _WRITE_ATTEMPTS:
                        raise LocalFileError("Could not write the local record.") from None
            raise LocalFileError("Could not write the local record.")

    def _run_once(self, work):
        try:
            conn = self._connection()
            self._chmod_files()
            conn.execute("BEGIN IMMEDIATE")
        except LocalFileError:
            raise
        except sqlite3.OperationalError:
            raise
        except sqlite3.Error:
            self._drop_connection()
            raise LocalFileError("Could not write the local record.") from None
        try:
            result = work(conn)
            conn.execute("COMMIT")
        except LocalFileError:
            self._rollback()
            raise
        except sqlite3.OperationalError:
            raise
        except sqlite3.Error:
            self._rollback()
            self._drop_connection()
            raise LocalFileError("Could not write the local record.") from None
        except Exception:
            self._rollback()
            raise
        self._chmod_files()
        return result

    def _connection(self) -> sqlite3.Connection:
        self._ensure_directory()
        if self._conn is not None:
            return self._conn
        self._require_database_file()
        try:
            conn = sqlite3.connect(
                self.path,
                timeout=_BUSY_TIMEOUT_MS / 1000,
                isolation_level=None,
                check_same_thread=False,
            )
        except sqlite3.OperationalError:
            self._chmod_files()
            raise
        except sqlite3.Error:
            self._chmod_files()
            raise LocalFileError("Could not write the local record.") from None
        self._chmod_files()
        try:
            conn.execute(f"PRAGMA busy_timeout={_BUSY_TIMEOUT_MS}")
            conn.execute("PRAGMA journal_mode=WAL")
            self._ensure_schema(conn)
            self._chmod_files()
        except sqlite3.OperationalError:
            conn.close()
            self._chmod_files()
            raise
        except sqlite3.Error:
            conn.close()
            self._chmod_files()
            raise LocalFileError("Could not write the local record.") from None
        except LocalFileError:
            conn.close()
            self._chmod_files()
            raise
        self._conn = conn
        return conn

    def _drop_connection(self) -> None:
        conn = self._conn
        self._conn = None
        if conn is not None:
            try:
                conn.close()
            except sqlite3.Error:
                pass
            self._chmod_files()

    def _rollback(self) -> None:
        if self._conn is None:
            return
        try:
            self._conn.execute("ROLLBACK")
        except sqlite3.Error:
            self._drop_connection()

    def _ensure_directory(self) -> None:
        directory = self.path.parent
        if directory.exists() and not directory.is_dir():
            raise LocalFileError("Could not write the local record.")
        missing: list[Path] = []
        cursor = directory
        while not cursor.exists():
            missing.append(cursor)
            if cursor.parent == cursor:
                break
            cursor = cursor.parent
        for path in reversed(missing):
            try:
                path.mkdir(mode=0o700)
            except FileExistsError:
                continue
            except OSError:
                raise LocalFileError("Could not write the local record.") from None
            self._chmod_directory(path)

    def _chmod_directory(self, directory: Path) -> None:
        if not _may_restrict(directory):
            return
        try:
            os.chmod(directory, 0o700)
        except OSError:
            raise LocalFileError("Could not write the local record.") from None

    def _require_database_file(self) -> None:
        if not self.path.exists():
            return
        if not self.path.is_file():
            raise LocalFileError("Could not write the local record.")
        try:
            size = self.path.stat().st_size
        except OSError:
            raise LocalFileError("Could not write the local record.") from None
        if size == 0:
            return
        try:
            with self.path.open("rb") as handle:
                header = handle.read(16)
        except OSError:
            raise LocalFileError("Could not write the local record.") from None
        if header != _SQLITE_HEADER:
            raise LocalFileError("Could not write the local record.")

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS local_records (
                decision_event_hash TEXT PRIMARY KEY,
                outcome_event_hash TEXT,
                outcome_pending INTEGER NOT NULL,
                agent_name TEXT NOT NULL,
                tool_name TEXT NOT NULL,
                decision_bytes BLOB NOT NULL,
                outcome_bytes BLOB,
                tool_call_sha256 TEXT NOT NULL,
                result_sha256 TEXT,
                agent_public_key TEXT,
                outcome_decision_event_hash TEXT
            )
            """
        )

    def _chmod_files(self) -> None:
        text = str(self.path)
        for path in (
            self.path,
            Path(text + "-wal"),
            Path(text + "-shm"),
            Path(text + "-journal"),
        ):
            try:
                if path.exists():
                    os.chmod(path, 0o600)
            except OSError:
                raise LocalFileError("Could not write the local record.") from None


def _may_restrict(directory: Path) -> bool:
    """Shared directories stay as they are. A database file there is still mode 0600."""
    candidates = [directory]
    try:
        candidates.append(directory.resolve())
    except OSError:
        return False
    blocked = set(_SHARED_DIRECTORIES)
    home = Path.home()
    blocked.add(home)
    try:
        blocked.add(home.resolve())
    except OSError:
        pass
    return all(path not in blocked for path in candidates)


def _read_row(row: Any) -> LocalRecord | UnreadableLocalRow:
    try:
        rowid = row[0]
        body = row[1:]
    except (TypeError, IndexError):
        return UnreadableLocalRow(name="row")
    parsed = _parse_row(body)
    if parsed is not None:
        return parsed
    decision = body[0] if body else None
    if isinstance(decision, str) and decision:
        return UnreadableLocalRow(name=decision)
    if isinstance(rowid, int):
        return UnreadableLocalRow(name=f"row {rowid}")
    return UnreadableLocalRow(name="row")


def _parse_row(row: Any) -> LocalRecord | None:
    try:
        (
            decision,
            outcome_event,
            pending,
            agent_name,
            tool_name,
            decision_bytes,
            outcome_bytes,
            tool_hash,
            result_hash,
            public_key,
            outcome_decision,
        ) = row
    except (TypeError, ValueError):
        return None
    if not all(isinstance(value, str) and value for value in (decision, agent_name, tool_name, tool_hash)):
        return None
    if not isinstance(decision_bytes, (bytes, bytearray)):
        return None
    if pending not in (0, 1):
        return None
    if outcome_event is not None and not isinstance(outcome_event, str):
        return None
    if outcome_bytes is not None and not isinstance(outcome_bytes, (bytes, bytearray)):
        return None
    if result_hash is not None and not isinstance(result_hash, str):
        return None
    if public_key is not None and not isinstance(public_key, str):
        return None
    if outcome_decision is not None and not isinstance(outcome_decision, str):
        return None
    return LocalRecord(
        decision_event_hash=decision,
        outcome_event_hash=outcome_event or None,
        outcome_pending=pending == 1,
        agent_name=agent_name,
        tool_name=tool_name,
        decision_bytes=bytes(decision_bytes),
        outcome_bytes=bytes(outcome_bytes) if outcome_bytes is not None else None,
        tool_call_sha256=tool_hash,
        result_sha256=result_hash or None,
        agent_public_key=public_key or None,
        outcome_decision_event_hash=outcome_decision or None,
    )
