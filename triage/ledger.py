"""Persistent SQLite Incident Triage Ledger."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any, Dict, List, Optional

from triage.incident_engine import FullTriageReport


class IncidentLedger:
    """Stores connectivity triage reports for NOC/IT auditability and ticket export."""

    def __init__(self, db_path: str | Path = "triage_ledger.db") -> None:
        self._conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                timestamp_utc TEXT NOT NULL,
                target TEXT NOT NULL,
                severity TEXT NOT NULL,
                probable_root_cause TEXT NOT NULL,
                summary TEXT NOT NULL,
                report_json TEXT NOT NULL,
                markdown_report TEXT NOT NULL
            )
            """
        )
        self._conn.commit()

    def record(self, report: FullTriageReport) -> None:
        self._conn.execute(
            """
            INSERT OR REPLACE INTO incidents
            (incident_id, timestamp_utc, target, severity, probable_root_cause, summary, report_json, markdown_report)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report.incident_id,
                report.timestamp_utc,
                report.target,
                report.severity,
                report.probable_root_cause,
                report.summary,
                json.dumps(report.to_dict()),
                report.to_markdown(),
            ),
        )
        self._conn.commit()

    def list_recent(self, limit: int = 25) -> List[Dict[str, Any]]:
        rows = self._conn.execute(
            """
            SELECT incident_id, timestamp_utc, target, severity, probable_root_cause, summary
            FROM incidents
            ORDER BY timestamp_utc DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
        return [dict(r) for r in rows]

    def get_markdown(self, incident_id: str) -> Optional[str]:
        row = self._conn.execute(
            "SELECT markdown_report FROM incidents WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
        return str(row["markdown_report"]) if row else None

    def close(self) -> None:
        self._conn.close()
