"""Persistent, bounded history of dashboard-managed Zeek captures."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Generator, List, Optional


def _utc_iso(timestamp: Optional[float]) -> Optional[str]:
    if timestamp is None:
        return None
    return datetime.fromtimestamp(timestamp, tz=timezone.utc).isoformat().replace("+00:00", "Z")


class CaptureHistory:
    """Persists capture summaries and normalized metadata without packet contents."""

    def __init__(
        self,
        path: Path | str,
        max_captures: int = 25,
        max_records_per_capture: int = 5000,
    ) -> None:
        self.path = Path(path)
        self.max_captures = max(1, max_captures)
        self.max_records_per_capture = max(1, max_records_per_capture)
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS captures (
                    id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    interface TEXT,
                    sensor_id TEXT,
                    started_at REAL NOT NULL,
                    finished_at REAL,
                    status TEXT NOT NULL,
                    records_seen INTEGER NOT NULL DEFAULT 0
                )
                """
            )
            columns = {
                row["name"] for row in connection.execute("PRAGMA table_info(captures)")
            }
            if "records_seen" not in columns:
                connection.execute(
                    "ALTER TABLE captures ADD COLUMN records_seen INTEGER NOT NULL DEFAULT 0"
                )
            connection.execute(
                """
                CREATE TABLE IF NOT EXISTS capture_records (
                    capture_id TEXT NOT NULL REFERENCES captures(id) ON DELETE CASCADE,
                    flow_id TEXT NOT NULL,
                    ingested_at REAL NOT NULL,
                    record_json TEXT NOT NULL,
                    PRIMARY KEY (capture_id, flow_id)
                )
                """
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS capture_records_order ON capture_records(capture_id, ingested_at)"
            )
            connection.execute(
                """
                UPDATE captures
                SET status = 'INTERRUPTED', finished_at = ?
                WHERE status = 'RUNNING'
                """,
                (time.time(),),
            )
            self._prune(connection)

    @contextmanager
    def _connect(self) -> Generator[sqlite3.Connection, None, None]:
        connection = sqlite3.connect(self.path, timeout=10)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        try:
            with connection:
                yield connection
        finally:
            connection.close()

    def _prune(self, connection: sqlite3.Connection) -> None:
        connection.execute(
            """
            DELETE FROM captures
            WHERE id NOT IN (
                SELECT id FROM captures ORDER BY started_at DESC, rowid DESC LIMIT ?
            )
            """,
            (self.max_captures,),
        )

    def start_capture(
        self,
        action: str,
        interface: Optional[str],
        sensor_id: Optional[str],
        started_at: Optional[float] = None,
    ) -> str:
        capture_id = uuid.uuid4().hex
        now = started_at if started_at is not None else time.time()
        kind = "Timed scan" if action == "scan" else "Sensor capture"
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                UPDATE captures SET status = 'INTERRUPTED', finished_at = ?
                WHERE status = 'RUNNING'
                """,
                (now,),
            )
            connection.execute(
                """
                INSERT INTO captures (id, kind, interface, sensor_id, started_at, status)
                VALUES (?, ?, ?, ?, ?, 'RUNNING')
                """,
                (capture_id, kind, interface, sensor_id, now),
            )
            self._prune(connection)
        return capture_id

    def record_flows(self, records: List[Dict[str, Any]]) -> None:
        if not records:
            return
        with self._lock, self._connect() as connection:
            active = connection.execute(
                "SELECT id FROM captures WHERE status = 'RUNNING' ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
            if active is None:
                return

            capture_id = active["id"]
            inserted = 0
            for record in records:
                flow_id = record.get("flow_id")
                if not isinstance(flow_id, str) or not flow_id:
                    continue
                cursor = connection.execute(
                    """
                    INSERT OR IGNORE INTO capture_records
                        (capture_id, flow_id, ingested_at, record_json)
                    VALUES (?, ?, ?, ?)
                    """,
                    (
                        capture_id,
                        flow_id,
                        float(record.get("ingested_at") or time.time()),
                        json.dumps(record, separators=(",", ":"), ensure_ascii=True),
                    ),
                )
                inserted += cursor.rowcount

            if inserted:
                connection.execute(
                    "UPDATE captures SET records_seen = records_seen + ? WHERE id = ?",
                    (inserted, capture_id),
                )

            excess = connection.execute(
                """
                SELECT flow_id FROM capture_records
                WHERE capture_id = ?
                ORDER BY ingested_at DESC, flow_id DESC
                LIMIT -1 OFFSET ?
                """,
                (capture_id, self.max_records_per_capture),
            ).fetchall()
            if excess:
                connection.executemany(
                    "DELETE FROM capture_records WHERE capture_id = ? AND flow_id = ?",
                    [(capture_id, row["flow_id"]) for row in excess],
                )

    def finish_capture(
        self,
        status: str = "COMPLETED",
        finished_at: Optional[float] = None,
    ) -> None:
        if status not in {"COMPLETED", "INTERRUPTED"}:
            raise ValueError("Capture status must be COMPLETED or INTERRUPTED.")
        now = finished_at if finished_at is not None else time.time()
        with self._lock, self._connect() as connection:
            connection.execute(
                """
                UPDATE captures SET status = ?, finished_at = ?
                WHERE status = 'RUNNING'
                """,
                (status, now),
            )

    def sync_sensor_state(self, running: bool) -> None:
        if not running:
            self.finish_capture()

    def list_captures(self, limit: int = 25) -> List[Dict[str, Any]]:
        bounded_limit = max(1, min(self.max_captures, int(limit)))
        with self._lock, self._connect() as connection:
            rows = connection.execute(
                """
                SELECT c.id, c.kind, c.interface, c.sensor_id, c.started_at,
                       c.finished_at, c.status, c.records_seen,
                       COUNT(r.flow_id) AS record_count
                FROM captures AS c
                LEFT JOIN capture_records AS r ON r.capture_id = c.id
                GROUP BY c.id
                ORDER BY c.started_at DESC
                LIMIT ?
                """,
                (bounded_limit,),
            ).fetchall()
        return [
            {
                "id": row["id"],
                "kind": row["kind"],
                "interface": row["interface"],
                "sensor_id": row["sensor_id"],
                "started_at": row["started_at"],
                "started_at_iso": _utc_iso(row["started_at"]),
                "finished_at": row["finished_at"],
                "finished_at_iso": _utc_iso(row["finished_at"]),
                "status": row["status"],
                "record_count": row["record_count"],
                "records_seen": row["records_seen"],
                "records_truncated": row["records_seen"] > row["record_count"],
            }
            for row in rows
        ]

    def get_capture(self, capture_id: str) -> Optional[Dict[str, Any]]:
        with self._lock, self._connect() as connection:
            capture = connection.execute(
                "SELECT * FROM captures WHERE id = ?",
                (capture_id,),
            ).fetchone()
            if capture is None:
                return None
            rows = connection.execute(
                """
                SELECT record_json FROM capture_records
                WHERE capture_id = ?
                ORDER BY ingested_at ASC, flow_id ASC
                """,
                (capture_id,),
            ).fetchall()
        return {
            "id": capture["id"],
            "kind": capture["kind"],
            "interface": capture["interface"],
            "sensor_id": capture["sensor_id"],
            "started_at": capture["started_at"],
            "started_at_iso": _utc_iso(capture["started_at"]),
            "finished_at": capture["finished_at"],
            "finished_at_iso": _utc_iso(capture["finished_at"]),
            "status": capture["status"],
            "record_count": len(rows),
            "records_seen": capture["records_seen"],
            "records_truncated": capture["records_seen"] > len(rows),
            "flows": [json.loads(row["record_json"]) for row in rows],
        }
