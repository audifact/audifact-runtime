"""Local SQLite database of outcome receipts Audifact has not accepted yet.

Each row holds the decision event hash, the result hash, and whether the
tool succeeded. Tool name, time, and MCP request id are labels so a person
can tell which call it was. Arguments and result bodies are not stored.

One row is inserted or deleted at a time. The decision hash is unique, and
the first row for that hash stays.
"""

from __future__ import annotations

import os
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


class PendingFileError(Exception):
    """The pending database could not be read or written. The message is safe."""


# Do not chmod a shared directory when the database path sits directly in it.
_SHARED_DIRECTORIES = (
    Path("/"),
    Path("/tmp"),
    Path("/var/tmp"),
    Path("/dev/shm"),
    Path("/home"),
)

_SQLITE_HEADER = b"SQLite format 3\x00"

# After the inline miss, wait this long. Each later refusal doubles it.
PENDING_BACKOFF_INITIAL_SECONDS = 30
PENDING_BACKOFF_CAP_SECONDS = 60 * 60


@dataclass(frozen=True)
class PendingOutcome:
    decision_event_hash: str
    result_sha256: str
    success: bool
    tool_name: str
    recorded_at: str
    request_id: str | None
    next_attempt_at: str = ""
    attempt_count: int = 0


def default_pending_path() -> Path:
    """Per-user database. It is outside the repo and outside the harness."""
    return Path.home() / ".local" / "state" / "audifact-runtime" / "pending.sqlite"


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


def as_utc(moment: datetime | None = None) -> datetime:
    if moment is None:
        return datetime.now(timezone.utc)
    if moment.tzinfo is None:
        return moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc)


def format_utc(moment: datetime) -> str:
    return as_utc(moment).strftime("%Y-%m-%dT%H:%M:%SZ")


def utc_now() -> str:
    return format_utc(datetime.now(timezone.utc))


def backoff_seconds(attempt_count: int) -> int:
    """How long to wait after this many failed tries. The first wait is 30 seconds."""
    power = max(int(attempt_count) - 1, 0)
    power = min(power, 16)
    delay = PENDING_BACKOFF_INITIAL_SECONDS * (2 ** power)
    if delay > PENDING_BACKOFF_CAP_SECONDS:
        return PENDING_BACKOFF_CAP_SECONDS
    return delay


class PendingStore:
    """One SQLite row per decision that still needs an outcome."""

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

    def entries(self) -> list[PendingOutcome]:
        def work(conn: sqlite3.Connection) -> list[PendingOutcome]:
            rows = conn.execute(
                """
                SELECT decision_event_hash, result_sha256, success, tool_name,
                       recorded_at, request_id, next_attempt_at, attempt_count
                FROM pending_outcomes
                ORDER BY recorded_at, decision_event_hash
                """
            ).fetchall()
            return _rows(rows)

        return self._run(work)

    def due(self, now: datetime | None = None) -> list[PendingOutcome]:
        stamp = format_utc(as_utc(now))

        def work(conn: sqlite3.Connection) -> list[PendingOutcome]:
            rows = conn.execute(
                """
                SELECT decision_event_hash, result_sha256, success, tool_name,
                       recorded_at, request_id, next_attempt_at, attempt_count
                FROM pending_outcomes
                WHERE next_attempt_at <= ?
                ORDER BY recorded_at, decision_event_hash
                """,
                (stamp,),
            ).fetchall()
            return _rows(rows)

        return self._run(work)

    def add(self, entry: PendingOutcome, *, now: datetime | None = None) -> bool:
        """Save one outcome. Return False when that decision is already saved."""
        moment = as_utc(now)
        next_attempt_at = format_utc(moment + timedelta(seconds=backoff_seconds(1)))

        def work(conn: sqlite3.Connection) -> bool:
            found = conn.execute(
                "SELECT 1 FROM pending_outcomes WHERE decision_event_hash = ?",
                (entry.decision_event_hash,),
            ).fetchone()
            if found is not None:
                return False
            conn.execute(
                """
                INSERT INTO pending_outcomes (
                    decision_event_hash, result_sha256, success, tool_name,
                    recorded_at, request_id, next_attempt_at, attempt_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    entry.decision_event_hash,
                    entry.result_sha256,
                    1 if entry.success else 0,
                    entry.tool_name,
                    entry.recorded_at,
                    entry.request_id,
                    next_attempt_at,
                    1,
                ),
            )
            return True

        return bool(self._run(work))

    def defer(
        self,
        decision_event_hash: str,
        *,
        next_attempt_at: str,
        attempt_count: int,
    ) -> None:
        """Push one row's next try later. Does not add or remove a row."""

        def work(conn: sqlite3.Connection) -> None:
            conn.execute(
                """
                UPDATE pending_outcomes
                SET next_attempt_at = ?, attempt_count = ?
                WHERE decision_event_hash = ?
                """,
                (next_attempt_at, int(attempt_count), decision_event_hash),
            )

        self._run(work)

    def remove(self, decision_event_hash: str) -> None:
        def work(conn: sqlite3.Connection) -> None:
            conn.execute(
                "DELETE FROM pending_outcomes WHERE decision_event_hash = ?",
                (decision_event_hash,),
            )

        self._run(work)

    def _run(self, work):
        with self._thread_lock:
            previous = os.umask(0o077)
            try:
                try:
                    conn = self._connection()
                    self._chmod_files()
                    conn.execute("BEGIN IMMEDIATE")
                except PendingFileError:
                    raise
                except sqlite3.Error:
                    self._drop_connection()
                    raise PendingFileError(
                        "Could not read the pending outcome database."
                    ) from None
                try:
                    result = work(conn)
                    conn.execute("COMMIT")
                except PendingFileError:
                    self._rollback()
                    raise
                except sqlite3.Error:
                    self._rollback()
                    self._drop_connection()
                    raise PendingFileError(
                        "Could not read the pending outcome database."
                    ) from None
                except Exception:
                    self._rollback()
                    raise
                self._chmod_files()
                return result
            finally:
                os.umask(previous)

    def _connection(self) -> sqlite3.Connection:
        self._ensure_directory()
        if self._conn is not None:
            return self._conn
        self._require_database_file()
        previous = os.umask(0o077)
        try:
            try:
                conn = sqlite3.connect(
                    self.path,
                    timeout=0.2,
                    isolation_level=None,
                    check_same_thread=False,
                )
            except sqlite3.Error:
                raise PendingFileError(
                    "Could not read the pending outcome database."
                ) from None
        finally:
            os.umask(previous)
        try:
            conn.execute("PRAGMA busy_timeout=200")
            # WAL keeps -wal and -shm beside the database. Those are chmod'd too.
            conn.execute("PRAGMA journal_mode=WAL")
            self._ensure_schema(conn)
            self._chmod_files()
        except sqlite3.Error:
            conn.close()
            raise PendingFileError("Could not read the pending outcome database.") from None
        except PendingFileError:
            conn.close()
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
            raise PendingFileError("Could not write the pending outcome database.")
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
                pass
            except OSError:
                raise PendingFileError(
                    "Could not write the pending outcome database."
                ) from None
            self._chmod_directory(path)
        self._chmod_directory(directory)

    def _chmod_directory(self, directory: Path) -> None:
        if not _may_restrict(directory):
            return
        try:
            os.chmod(directory, 0o700)
        except OSError:
            raise PendingFileError("Could not write the pending outcome database.") from None

    def _require_database_file(self) -> None:
        """Leave a non-SQLite file untouched. Opening it would rewrite it."""
        if not self.path.exists():
            return
        if not self.path.is_file():
            raise PendingFileError("Could not read the pending outcome database.")
        try:
            size = self.path.stat().st_size
        except OSError:
            raise PendingFileError("Could not read the pending outcome database.") from None
        if size == 0:
            return
        try:
            with self.path.open("rb") as handle:
                header = handle.read(16)
        except OSError:
            raise PendingFileError("Could not read the pending outcome database.") from None
        if header != _SQLITE_HEADER:
            raise PendingFileError("Could not read the pending outcome database.")

    def _ensure_schema(self, conn: sqlite3.Connection) -> None:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS pending_outcomes (
                decision_event_hash TEXT PRIMARY KEY,
                result_sha256 TEXT NOT NULL,
                success INTEGER NOT NULL,
                tool_name TEXT NOT NULL,
                recorded_at TEXT NOT NULL,
                request_id TEXT,
                next_attempt_at TEXT NOT NULL,
                attempt_count INTEGER NOT NULL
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
                raise PendingFileError(
                    "Could not write the pending outcome database."
                ) from None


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


def _rows(rows: list[Any]) -> list[PendingOutcome]:
    entries: list[PendingOutcome] = []
    for row in rows:
        parsed = _parse_row(row)
        if parsed is not None:
            entries.append(parsed)
    return entries


def _parse_row(row: Any) -> PendingOutcome | None:
    try:
        decision, digest, success, tool_name, recorded_at, request_id, next_attempt_at, attempt_count = row
    except (TypeError, ValueError):
        return None
    if not all(
        isinstance(value, str) and value
        for value in (decision, digest, tool_name, recorded_at, next_attempt_at)
    ):
        return None
    if request_id is not None and not isinstance(request_id, str):
        return None
    if success not in (0, 1):
        return None
    if isinstance(attempt_count, bool) or not isinstance(attempt_count, int):
        return None
    return PendingOutcome(
        decision_event_hash=decision,
        result_sha256=digest,
        success=success == 1,
        tool_name=tool_name,
        recorded_at=recorded_at,
        request_id=request_id,
        next_attempt_at=next_attempt_at,
        attempt_count=attempt_count,
    )
