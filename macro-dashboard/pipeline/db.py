"""
pipeline/db.py

DuckDB connection, schema initialisation, raw archive helper,
ingestion log helpers, and idempotent upsert for data_points.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any

import duckdb

DB_PATH = Path(__file__).parent.parent / "data" / "macro.duckdb"
RAW_ROOT = Path(__file__).parent.parent / "raw"

# ---------------------------------------------------------------------------
# Connection
# ---------------------------------------------------------------------------

def get_conn(db_path: Path = DB_PATH) -> duckdb.DuckDBPyConnection:
    """Return a DuckDB connection, creating the file if it does not exist."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    return duckdb.connect(str(db_path))


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS indicators (
    id          VARCHAR PRIMARY KEY,
    slug        VARCHAR UNIQUE NOT NULL,
    name        VARCHAR NOT NULL,
    category    VARCHAR,
    unit        VARCHAR,
    frequency   VARCHAR,
    source      VARCHAR,
    description TEXT,
    is_active   BOOLEAN DEFAULT true
);

CREATE TABLE IF NOT EXISTS data_points (
    id               VARCHAR PRIMARY KEY,
    indicator_id     VARCHAR NOT NULL REFERENCES indicators(id),
    date             DATE NOT NULL,
    value            DOUBLE,
    is_preliminary   BOOLEAN DEFAULT false,
    revision_number  INTEGER DEFAULT 0,
    source_url       TEXT,
    ingested_at      TIMESTAMPTZ DEFAULT now(),
    UNIQUE (indicator_id, date)
);

CREATE TABLE IF NOT EXISTS derived_metrics (
    id           VARCHAR PRIMARY KEY,
    indicator_id VARCHAR NOT NULL REFERENCES indicators(id),
    date         DATE NOT NULL,
    metric_type  VARCHAR NOT NULL,
    value        DOUBLE,
    computed_at  TIMESTAMPTZ DEFAULT now(),
    UNIQUE (indicator_id, date, metric_type)
);

CREATE TABLE IF NOT EXISTS ingestion_log (
    id           VARCHAR PRIMARY KEY,
    indicator_id VARCHAR,
    source       VARCHAR,
    status       VARCHAR NOT NULL,
    rows_written INTEGER DEFAULT 0,
    error        TEXT,
    raw_path     TEXT,
    started_at   TIMESTAMPTZ DEFAULT now(),
    finished_at  TIMESTAMPTZ
);
"""

INDEXES_SQL = """
CREATE INDEX IF NOT EXISTS idx_dp_indicator_date
    ON data_points (indicator_id, date DESC);

CREATE INDEX IF NOT EXISTS idx_dm_indicator_date_type
    ON derived_metrics (indicator_id, date DESC, metric_type);
"""


def init_schema(conn: duckdb.DuckDBPyConnection | None = None) -> None:
    """Create all tables and indexes. Safe to call multiple times."""
    close_after = conn is None
    if conn is None:
        conn = get_conn()
    try:
        for sql in SCHEMA_SQL.strip().split(";"):
            sql = sql.strip()
            if sql:
                conn.execute(sql)
        for sql in INDEXES_SQL.strip().split(";"):
            sql = sql.strip()
            if sql:
                conn.execute(sql)
    finally:
        if close_after:
            conn.close()


# ---------------------------------------------------------------------------
# Raw archive (US-05)
# ---------------------------------------------------------------------------

def save_raw(slug: str, content: bytes, ext: str, run_date: date | None = None) -> str:
    """
    Write raw response bytes to raw/<YYYY-MM-DD>/<slug>.<ext>.
    Returns the relative path string stored in ingestion_log.raw_path.
    """
    run_date = run_date or date.today()
    path = RAW_ROOT / run_date.isoformat() / f"{slug}.{ext}"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)
    return str(path.relative_to(Path(__file__).parent.parent))


# ---------------------------------------------------------------------------
# Ingestion log helpers (US-06)
# ---------------------------------------------------------------------------

def log_start(
    conn: duckdb.DuckDBPyConnection,
    source: str,
    indicator_id: str | None = None,
    raw_path: str | None = None,
) -> str:
    """Insert a running log row. Returns the new job id."""
    job_id = str(uuid.uuid4())
    conn.execute(
        """
        INSERT INTO ingestion_log (id, indicator_id, source, status, raw_path, started_at)
        VALUES (?, ?, ?, 'running', ?, ?)
        """,
        [job_id, indicator_id, source, raw_path, datetime.now(tz=timezone.utc)],
    )
    return job_id


def log_done(
    conn: duckdb.DuckDBPyConnection,
    job_id: str,
    rows_written: int = 0,
    raw_path: str | None = None,
) -> None:
    """Mark a log row as done."""
    conn.execute(
        """
        UPDATE ingestion_log
        SET status = 'done',
            rows_written = ?,
            raw_path = COALESCE(?, raw_path),
            finished_at = ?
        WHERE id = ?
        """,
        [rows_written, raw_path, datetime.now(tz=timezone.utc), job_id],
    )


def log_fail(
    conn: duckdb.DuckDBPyConnection,
    job_id: str,
    error: str,
) -> None:
    """Mark a log row as failed."""
    conn.execute(
        """
        UPDATE ingestion_log
        SET status = 'failed',
            error = ?,
            finished_at = ?
        WHERE id = ?
        """,
        [error, datetime.now(tz=timezone.utc), job_id],
    )


# ---------------------------------------------------------------------------
# Idempotent upsert (US-07)
# ---------------------------------------------------------------------------

def upsert_points(
    conn: duckdb.DuckDBPyConnection,
    rows: list[dict[str, Any]],
) -> int:
    """
    Insert data point rows, ignoring duplicates on (indicator_id, date).
    Returns the number of rows actually written.
    """
    if not rows:
        return 0

    before = conn.execute("SELECT COUNT(*) FROM data_points").fetchone()[0]

    for row in rows:
        conn.execute(
            """
            INSERT OR IGNORE INTO data_points
                (id, indicator_id, date, value, is_preliminary,
                 revision_number, source_url, ingested_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                str(uuid.uuid4()),
                row["indicator_id"],
                row["date"],
                row.get("value"),
                row.get("is_preliminary", False),
                row.get("revision_number", 0),
                row.get("source_url"),
                datetime.now(tz=timezone.utc),
            ],
        )

    after = conn.execute("SELECT COUNT(*) FROM data_points").fetchone()[0]
    return after - before


# ---------------------------------------------------------------------------
# CLI entry point: python -m pipeline.db init
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1 and sys.argv[1] == "init":
        conn = get_conn()
        init_schema(conn)
        conn.close()
        print(f"Schema initialised at {DB_PATH}")
    else:
        print("Usage: python -m pipeline.db init")
