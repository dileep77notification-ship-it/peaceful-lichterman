"""
tests/test_derived.py

Tests for pipeline/derived.py — YoY, MoM, 3-month MA computation.
Uses an in-memory DuckDB seeded with known values so results are predictable.
"""

from __future__ import annotations

import uuid
from datetime import date

import duckdb
import pytest

from pipeline.db import init_schema, upsert_points
from pipeline.derived import compute_all_derived
from pipeline.seed import seed as seed_db


# ---------------------------------------------------------------------------
# Fixture
# ---------------------------------------------------------------------------

@pytest.fixture
def conn_with_data(tmp_path):
    """
    DuckDB with one indicator (cpi_inflation) and 15 monthly data points.
    Known values allow exact assertion of YoY / MoM / MA.
    """
    db_path = tmp_path / "derived_test.duckdb"
    conn = duckdb.connect(str(db_path))
    init_schema(conn)
    seed_db(conn)

    iid = conn.execute(
        "SELECT id FROM indicators WHERE slug = 'cpi_inflation'"
    ).fetchone()[0]

    # 15 months of CPI data: Jan 2024 – Mar 2025
    monthly_values = [
        (date(2024, 1, 1),  5.10),
        (date(2024, 2, 1),  5.09),
        (date(2024, 3, 1),  4.85),
        (date(2024, 4, 1),  4.83),
        (date(2024, 5, 1),  4.75),
        (date(2024, 6, 1),  5.08),
        (date(2024, 7, 1),  3.54),
        (date(2024, 8, 1),  3.65),
        (date(2024, 9, 1),  5.49),
        (date(2024, 10, 1), 6.21),
        (date(2024, 11, 1), 5.48),
        (date(2024, 12, 1), 5.22),
        (date(2025, 1, 1),  4.31),
        (date(2025, 2, 1),  3.61),
        (date(2025, 3, 1),  3.34),
    ]

    rows = [
        {"indicator_id": iid, "date": dt, "value": v}
        for dt, v in monthly_values
    ]
    upsert_points(conn, rows)
    return conn, iid


# ---------------------------------------------------------------------------
# Derived metric tests
# ---------------------------------------------------------------------------

def test_compute_all_derived_runs_without_error(conn_with_data):
    conn, _ = conn_with_data
    n = compute_all_derived(conn)
    assert n > 0


def test_yoy_computed_for_overlapping_months(conn_with_data):
    conn, iid = conn_with_data
    compute_all_derived(conn)
    rows = conn.execute(
        """
        SELECT date, value FROM derived_metrics
        WHERE indicator_id = ? AND metric_type = 'yoy'
        ORDER BY date
        """,
        [iid],
    ).fetchall()
    # YoY needs 12 prior months, so only months 13-15 get a value (Jan-Mar 2025)
    assert len(rows) == 3
    dates = [r[0] for r in rows]
    assert date(2025, 1, 1) in dates
    assert date(2025, 2, 1) in dates
    assert date(2025, 3, 1) in dates


def test_yoy_value_correct(conn_with_data):
    conn, iid = conn_with_data
    compute_all_derived(conn)
    # Jan 2025 YoY: (4.31 - 5.10) / 5.10 * 100 = -15.49...
    row = conn.execute(
        """
        SELECT value FROM derived_metrics
        WHERE indicator_id = ? AND metric_type = 'yoy' AND date = ?
        """,
        [iid, date(2025, 1, 1)],
    ).fetchone()
    assert row is not None
    expected = (4.31 - 5.10) / abs(5.10) * 100
    assert row[0] == pytest.approx(expected, rel=1e-3)


def test_mom_computed_from_second_month(conn_with_data):
    conn, iid = conn_with_data
    compute_all_derived(conn)
    rows = conn.execute(
        """
        SELECT date FROM derived_metrics
        WHERE indicator_id = ? AND metric_type = 'mom'
        ORDER BY date
        """,
        [iid],
    ).fetchall()
    # MoM needs 1 prior month, so months 2-15 get a value (14 rows)
    assert len(rows) == 14


def test_mom_value_correct(conn_with_data):
    conn, iid = conn_with_data
    compute_all_derived(conn)
    # Feb 2024 MoM: (5.09 - 5.10) / 5.10 * 100 = -0.196...
    row = conn.execute(
        """
        SELECT value FROM derived_metrics
        WHERE indicator_id = ? AND metric_type = 'mom' AND date = ?
        """,
        [iid, date(2024, 2, 1)],
    ).fetchone()
    assert row is not None
    expected = (5.09 - 5.10) / abs(5.10) * 100
    assert row[0] == pytest.approx(expected, rel=1e-3)


def test_ma_3m_computed_from_third_month(conn_with_data):
    conn, iid = conn_with_data
    compute_all_derived(conn)
    rows = conn.execute(
        """
        SELECT date FROM derived_metrics
        WHERE indicator_id = ? AND metric_type = 'ma_3m'
        ORDER BY date
        """,
        [iid],
    ).fetchall()
    # 3-month MA: all 15 rows get a value (window includes current + up to 2 prior)
    assert len(rows) == 15


def test_ma_3m_value_correct(conn_with_data):
    conn, iid = conn_with_data
    compute_all_derived(conn)
    # Mar 2024 MA: avg(5.10, 5.09, 4.85) = 5.013...
    row = conn.execute(
        """
        SELECT value FROM derived_metrics
        WHERE indicator_id = ? AND metric_type = 'ma_3m' AND date = ?
        """,
        [iid, date(2024, 3, 1)],
    ).fetchone()
    assert row is not None
    expected = round((5.10 + 5.09 + 4.85) / 3, 4)
    assert row[0] == pytest.approx(expected, rel=1e-3)


def test_compute_all_derived_is_idempotent(conn_with_data):
    conn, iid = conn_with_data
    n1 = compute_all_derived(conn)
    n2 = compute_all_derived(conn)
    count1 = conn.execute("SELECT COUNT(*) FROM derived_metrics").fetchone()[0]
    compute_all_derived(conn)
    count2 = conn.execute("SELECT COUNT(*) FROM derived_metrics").fetchone()[0]
    assert count1 == count2


def test_no_derived_metrics_without_data(tmp_path):
    db_path = tmp_path / "empty.duckdb"
    conn = duckdb.connect(str(db_path))
    init_schema(conn)
    seed_db(conn)
    n = compute_all_derived(conn)
    assert n == 0
    conn.close()
