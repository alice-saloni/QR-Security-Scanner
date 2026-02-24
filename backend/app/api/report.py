"""
Report API Router

Provides endpoints to store and retrieve past scan reports.
Uses a SQLite database for persistence.
"""

import sqlite3
import json
import os
from datetime import datetime, timezone
from typing import List, Optional

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

router = APIRouter(prefix="/api", tags=["reports"])

DB_PATH = os.getenv("QR_SCANNER_DB", "qr_scanner.db")


def _get_db() -> sqlite3.Connection:
    """Get a SQLite connection and ensure the reports table exists."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("""
        CREATE TABLE IF NOT EXISTS reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            payload TEXT NOT NULL,
            content_type TEXT,
            score REAL,
            verdict TEXT,
            full_report TEXT,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    return conn


class ReportSummary(BaseModel):
    id: int
    payload: str
    content_type: Optional[str]
    score: Optional[float]
    verdict: Optional[str]
    created_at: str


class ReportDetail(ReportSummary):
    full_report: Optional[dict]


def save_report(report: dict) -> int:
    """Persist a scan report to the database.

    Args:
        report: Full scan report dict.

    Returns:
        The row ID of the saved report.
    """
    conn = _get_db()
    score_data = report.get("score", {})
    cursor = conn.execute(
        """INSERT INTO reports (payload, content_type, score, verdict, full_report, created_at)
           VALUES (?, ?, ?, ?, ?, ?)""",
        (
            report.get("payload", ""),
            report.get("content_type"),
            score_data.get("final_score") if score_data else None,
            score_data.get("verdict") if score_data else None,
            json.dumps(report),
            datetime.now(timezone.utc).isoformat(),
        ),
    )
    conn.commit()
    row_id = cursor.lastrowid
    conn.close()
    return row_id


@router.get("/reports", response_model=List[ReportSummary])
async def list_reports(limit: int = 50, offset: int = 0):
    """List recent scan reports.

    Args:
        limit: Maximum number of reports to return.
        offset: Pagination offset.

    Returns:
        List of report summaries.
    """
    conn = _get_db()
    rows = conn.execute(
        "SELECT id, payload, content_type, score, verdict, created_at FROM reports ORDER BY id DESC LIMIT ? OFFSET ?",
        (limit, offset),
    ).fetchall()
    conn.close()
    return [dict(row) for row in rows]


@router.get("/reports/{report_id}", response_model=ReportDetail)
async def get_report(report_id: int):
    """Retrieve a single report by ID.

    Args:
        report_id: The report row ID.

    Returns:
        Full report detail including analysis breakdown.
    """
    conn = _get_db()
    row = conn.execute(
        "SELECT id, payload, content_type, score, verdict, full_report, created_at FROM reports WHERE id = ?",
        (report_id,),
    ).fetchone()
    conn.close()

    if not row:
        raise HTTPException(status_code=404, detail="Report not found")

    data = dict(row)
    data["full_report"] = json.loads(data["full_report"]) if data["full_report"] else None
    return data
