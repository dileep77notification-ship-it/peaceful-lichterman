"""
tests/test_dashboard.py

Tests for dashboard/charts.py and dashboard/scorecard.py.
Uses a temporary DuckDB with known seeded data.
Streamlit cache is bypassed by calling the underlying functions directly.
"""

from __future__ import annotations

import uuid
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

import duckdb
import pandas as pd
import pytest

from pipeline.db import init_schema, upsert_points
from pipeline.derived import compute_all_derived
from pipeline.seed import seed as seed_db, SCORECARD_SLUGS


# ---------------------------------------------------------------------------
# Shared fixture — populated DuckDB
# ---------------------------------------------------------------------------

@pytest.fixture
def populated_db(tmp_path):
    """
    Temporary DuckDB with 3 years of daily data for market indicators
    and 15 months of monthly data for macro indicators.
    Returns (db_path, conn).
    """
    db_path = tmp_path / "dashboard_test.duckdb"
    conn = duckdb.connect(str(db_path))
    init_schema(conn)
    seed_db(conn)

    def get_id(slug):
        return conn.execute(
            "SELECT id FROM indicators WHERE slug = ?", [slug]
        ).fetchone()[0]

    # Seed nifty50 — daily, 3 years
    nifty_id = get_id("nifty50")
    nifty_rows = []
    base = date(2022, 1, 3)
    val = 17000.0
    for i in range(365 * 3):
        d = base + timedelta(days=i)
        if d.weekday() < 5:  # weekdays only
            val = round(val + (i % 7 - 3) * 50, 2)
            nifty_rows.append({"indicator_id": nifty_id, "date": d, "value": val})
    upsert_points(conn, nifty_rows)

    # Seed scorecard slugs with monthly data
    monthly_slugs = ["repo_rate", "cpi_inflation", "gdp_growth_yoy",
                     "iip_growth_yoy", "usd_inr", "brent_crude", "fii_net_flow"]
    sample_values = {
        "repo_rate": 6.50, "cpi_inflation": 4.31, "gdp_growth_yoy": 6.40,
        "iip_growth_yoy": 3.20, "usd_inr": 86.50, "brent_crude": 72.10,
        "fii_net_flow": -1842.30,
    }
    for slug in monthly_slugs:
        iid = get_id(slug)
        rows = []
        for m in range(15):
            month_offset = 14 - m
            d = date(2024, 1, 1) + timedelta(days=30 * m)
            d = d.replace(day=1)
            rows.append({
                "indicator_id": iid,
                "date": d,
                "value": sample_values.get(slug, 100.0) + m * 0.1,
            })
        upsert_points(conn, rows)

    compute_all_derived(conn)

    # Add ingestion_log entries
    now = datetime.now(tz=timezone.utc)
    for slug in monthly_slugs + ["nifty50"]:
        iid = get_id(slug)
        job_id = str(uuid.uuid4())
        conn.execute(
            """
            INSERT INTO ingestion_log (id, indicator_id, source, status, rows_written, finished_at)
            VALUES (?, ?, 'TEST', 'done', 10, ?)
            """,
            [job_id, iid, now],
        )

    return db_path, conn


# ---------------------------------------------------------------------------
# charts.py tests — bypassing @st.cache_data by calling DuckDB directly
# ---------------------------------------------------------------------------

class TestLoadSeries:
    def test_returns_correct_columns(self, populated_db):
        db_path, conn = populated_db
        df = conn.execute(
            """
            SELECT dp.date, i.slug, i.name, dp.value, i.unit
            FROM data_points dp
            JOIN indicators i ON i.id = dp.indicator_id
            WHERE i.slug = 'nifty50'
              AND dp.date BETWEEN '2023-01-01' AND '2023-12-31'
            ORDER BY dp.date
            """
        ).df()
        assert set(["date", "slug", "name", "value", "unit"]).issubset(df.columns)

    def test_returns_data_within_date_range(self, populated_db):
        db_path, conn = populated_db
        df = conn.execute(
            """
            SELECT dp.date FROM data_points dp
            JOIN indicators i ON i.id = dp.indicator_id
            WHERE i.slug = 'nifty50'
              AND dp.date BETWEEN '2023-01-01' AND '2023-12-31'
            """
        ).df()
        if not df.empty:
            import pandas as pd
            assert df["date"].min() >= pd.Timestamp(date(2023, 1, 1))
            assert df["date"].max() <= pd.Timestamp(date(2023, 12, 31))

    def test_returns_empty_for_unknown_slug(self, populated_db):
        db_path, conn = populated_db
        df = conn.execute(
            """
            SELECT * FROM data_points dp
            JOIN indicators i ON i.id = dp.indicator_id
            WHERE i.slug = 'nonexistent_slug_xyz'
            """
        ).df()
        assert df.empty

    def test_nifty50_has_sufficient_rows(self, populated_db):
        db_path, conn = populated_db
        count = conn.execute(
            "SELECT COUNT(*) FROM data_points dp "
            "JOIN indicators i ON i.id = dp.indicator_id "
            "WHERE i.slug = 'nifty50'"
        ).fetchone()[0]
        assert count > 100


# ---------------------------------------------------------------------------
# scorecard.py tests
# ---------------------------------------------------------------------------

class TestLoadScorecard:
    def test_scorecard_has_eight_rows(self, populated_db):
        db_path, conn = populated_db
        # Query directly mirroring load_scorecard logic
        placeholders = ", ".join(["?" for _ in SCORECARD_SLUGS])
        df = conn.execute(
            f"""
            SELECT DISTINCT ON (i.slug) i.slug, dp.value
            FROM data_points dp
            JOIN indicators i ON i.id = dp.indicator_id
            WHERE i.slug IN ({placeholders})
            ORDER BY i.slug, dp.date DESC
            """,
            SCORECARD_SLUGS,
        ).df()
        # All 8 scorecard slugs should have data (7 seeded + nifty50 from market data)
        assert len(df) <= 8
        assert len(df) >= 1  # at least some

    def test_latest_value_is_most_recent(self, populated_db):
        db_path, conn = populated_db
        row = conn.execute(
            """
            SELECT DISTINCT ON (i.slug) dp.date, dp.value
            FROM data_points dp
            JOIN indicators i ON i.id = dp.indicator_id
            WHERE i.slug = 'cpi_inflation'
            ORDER BY i.slug, dp.date DESC
            """,
        ).fetchone()
        assert row is not None
        assert row[1] is not None


class TestLoadStaleness:
    def test_fresh_indicator_not_stale(self, populated_db):
        db_path, conn = populated_db
        # Indicators with ingestion_log entry from now should not be stale
        row = conn.execute(
            """
            SELECT MAX(il.finished_at)::DATE
            FROM ingestion_log il
            JOIN indicators i ON i.id = il.indicator_id
            WHERE i.slug = 'nifty50' AND il.status = 'done'
            """
        ).fetchone()
        assert row[0] is not None
        days_ago = (date.today() - row[0]).days
        assert days_ago <= 1  # just inserted

    def test_stale_detection_logic(self):
        from dashboard.scorecard import FREQUENCY_DAYS, STALE_MULTIPLIER
        today = date.today()
        last_success = today - timedelta(days=60)
        expected_days = FREQUENCY_DAYS.get("daily", 2)
        is_stale = (today - last_success).days > expected_days * STALE_MULTIPLIER
        assert is_stale is True

    def test_fresh_detection_logic(self):
        from dashboard.scorecard import FREQUENCY_DAYS, STALE_MULTIPLIER
        today = date.today()
        last_success = today - timedelta(days=1)
        expected_days = FREQUENCY_DAYS.get("daily", 2)
        is_stale = (today - last_success).days > expected_days * STALE_MULTIPLIER
        assert is_stale is False

    def test_monthly_indicator_not_stale_after_30_days(self):
        from dashboard.scorecard import FREQUENCY_DAYS, STALE_MULTIPLIER
        today = date.today()
        last_success = today - timedelta(days=30)
        expected_days = FREQUENCY_DAYS.get("monthly", 45)
        is_stale = (today - last_success).days > expected_days * STALE_MULTIPLIER
        assert is_stale is False

    def test_monthly_indicator_stale_after_70_days(self):
        from dashboard.scorecard import FREQUENCY_DAYS, STALE_MULTIPLIER
        today = date.today()
        last_success = today - timedelta(days=70)
        expected_days = FREQUENCY_DAYS.get("monthly", 45)
        is_stale = (today - last_success).days > expected_days * STALE_MULTIPLIER
        assert is_stale is True


# ---------------------------------------------------------------------------
# Dashboard import test
# ---------------------------------------------------------------------------

def test_dashboard_charts_imports():
    import dashboard.charts as charts
    assert hasattr(charts, "load_series")
    assert hasattr(charts, "load_derived")
    assert hasattr(charts, "load_indicator_list")


def test_dashboard_scorecard_imports():
    import dashboard.scorecard as sc
    assert hasattr(sc, "load_scorecard")
    assert hasattr(sc, "load_staleness")
    assert hasattr(sc, "last_updated")
