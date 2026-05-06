"""
tests/test_db.py

Tests for pipeline/db.py — Batch 1 foundation layer.
All tests use a temporary in-memory DuckDB, never touching data/macro.duckdb.
"""

from __future__ import annotations

import tempfile
from datetime import date, datetime, timezone
from pathlib import Path

import duckdb
import pytest

from pipeline.db import (
    get_conn,
    init_schema,
    log_done,
    log_fail,
    log_start,
    save_raw,
    upsert_points,
)


# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------

@pytest.fixture
def tmp_conn(tmp_path):
    """Temporary DuckDB connection for each test."""
    db_file = tmp_path / "test.duckdb"
    conn = duckdb.connect(str(db_file))
    init_schema(conn)
    yield conn
    conn.close()


@pytest.fixture
def seeded_conn(tmp_conn):
    """Connection with one indicator seeded."""
    tmp_conn.execute(
        """
        INSERT INTO indicators (id, slug, name, category, unit, frequency, source, is_active)
        VALUES ('ind-001', 'repo_rate', 'RBI Repo Rate', 'Monetary Policy', '%', 'event', 'RBI', true)
        """
    )
    return tmp_conn


# ---------------------------------------------------------------------------
# Schema tests (US-07)
# ---------------------------------------------------------------------------

def test_init_schema_creates_all_tables(tmp_conn):
    tables = {
        row[0]
        for row in tmp_conn.execute(
            "SELECT table_name FROM information_schema.tables WHERE table_schema = 'main'"
        ).fetchall()
    }
    assert "indicators" in tables
    assert "data_points" in tables
    assert "derived_metrics" in tables
    assert "ingestion_log" in tables


def test_init_schema_is_idempotent(tmp_conn):
    """Calling init_schema twice must not raise."""
    init_schema(tmp_conn)
    init_schema(tmp_conn)
    tables = tmp_conn.execute("SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'main'").fetchone()[0]
    assert tables >= 4


# ---------------------------------------------------------------------------
# Upsert tests (US-07)
# ---------------------------------------------------------------------------

def test_upsert_inserts_new_row(seeded_conn):
    rows = [
        {
            "indicator_id": "ind-001",
            "date": date(2025, 3, 1),
            "value": 6.5,
        }
    ]
    written = upsert_points(seeded_conn, rows)
    assert written == 1
    count = seeded_conn.execute("SELECT COUNT(*) FROM data_points").fetchone()[0]
    assert count == 1


def test_upsert_ignores_duplicate(seeded_conn):
    rows = [{"indicator_id": "ind-001", "date": date(2025, 3, 1), "value": 6.5}]
    upsert_points(seeded_conn, rows)
    # Insert same row again
    written_second = upsert_points(seeded_conn, rows)
    assert written_second == 0
    count = seeded_conn.execute("SELECT COUNT(*) FROM data_points").fetchone()[0]
    assert count == 1


def test_upsert_multiple_rows(seeded_conn):
    rows = [
        {"indicator_id": "ind-001", "date": date(2025, 1, 1), "value": 6.25},
        {"indicator_id": "ind-001", "date": date(2025, 2, 1), "value": 6.50},
        {"indicator_id": "ind-001", "date": date(2025, 3, 1), "value": 6.50},
    ]
    written = upsert_points(seeded_conn, rows)
    assert written == 3


def test_upsert_empty_list(seeded_conn):
    written = upsert_points(seeded_conn, [])
    assert written == 0


def test_upsert_returns_correct_net_count(seeded_conn):
    rows = [
        {"indicator_id": "ind-001", "date": date(2025, 1, 1), "value": 6.25},
        {"indicator_id": "ind-001", "date": date(2025, 2, 1), "value": 6.50},
    ]
    upsert_points(seeded_conn, rows)
    # Add one new, one duplicate
    rows2 = [
        {"indicator_id": "ind-001", "date": date(2025, 2, 1), "value": 6.50},
        {"indicator_id": "ind-001", "date": date(2025, 3, 1), "value": 6.50},
    ]
    written = upsert_points(seeded_conn, rows2)
    assert written == 1


# ---------------------------------------------------------------------------
# Ingestion log tests (US-06)
# ---------------------------------------------------------------------------

def test_log_start_creates_running_row(seeded_conn):
    job_id = log_start(seeded_conn, source="RBI", indicator_id="ind-001")
    row = seeded_conn.execute(
        "SELECT status, source, indicator_id FROM ingestion_log WHERE id = ?",
        [job_id],
    ).fetchone()
    assert row is not None
    assert row[0] == "running"
    assert row[1] == "RBI"
    assert row[2] == "ind-001"


def test_log_done_updates_row(seeded_conn):
    job_id = log_start(seeded_conn, source="RBI")
    log_done(seeded_conn, job_id, rows_written=5, raw_path="raw/2025-03-21/rbi.html")
    row = seeded_conn.execute(
        "SELECT status, rows_written, raw_path, finished_at FROM ingestion_log WHERE id = ?",
        [job_id],
    ).fetchone()
    assert row[0] == "done"
    assert row[1] == 5
    assert row[2] == "raw/2025-03-21/rbi.html"
    assert row[3] is not None


def test_log_fail_updates_row(seeded_conn):
    job_id = log_start(seeded_conn, source="RBI")
    log_fail(seeded_conn, job_id, error="connection timeout")
    row = seeded_conn.execute(
        "SELECT status, error, finished_at FROM ingestion_log WHERE id = ?",
        [job_id],
    ).fetchone()
    assert row[0] == "failed"
    assert "timeout" in row[1]
    assert row[2] is not None


def test_log_start_without_indicator_id(seeded_conn):
    job_id = log_start(seeded_conn, source="FRED")
    row = seeded_conn.execute(
        "SELECT indicator_id FROM ingestion_log WHERE id = ?", [job_id]
    ).fetchone()
    assert row[0] is None


# ---------------------------------------------------------------------------
# save_raw tests (US-05)
# ---------------------------------------------------------------------------

def test_save_raw_writes_file(tmp_path, monkeypatch):
    import pipeline.db as db_module
    monkeypatch.setattr(db_module, "RAW_ROOT", tmp_path / "raw")

    content = b"<html>test</html>"
    rel_path = save_raw("rbi_rates", content, "html", run_date=date(2025, 3, 21))

    written = (tmp_path / "raw" / "2025-03-21" / "rbi_rates.html")
    assert written.exists()
    assert written.read_bytes() == content


def test_save_raw_returns_relative_path(tmp_path, monkeypatch):
    import pipeline.db as db_module
    monkeypatch.setattr(db_module, "RAW_ROOT", tmp_path / "raw")

    rel_path = save_raw("fred_combined", b"{}", "json", run_date=date(2025, 3, 21))
    assert "fred_combined.json" in rel_path
    assert "2025-03-21" in rel_path


def test_save_raw_creates_parent_dirs(tmp_path, monkeypatch):
    import pipeline.db as db_module
    monkeypatch.setattr(db_module, "RAW_ROOT", tmp_path / "raw")

    save_raw("nse_combined", b"[]", "json", run_date=date(2025, 1, 15))
    assert (tmp_path / "raw" / "2025-01-15").is_dir()
