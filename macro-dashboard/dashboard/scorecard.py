"""
dashboard/scorecard.py

Data loading for the scorecard panel and stale-data alerts.
"""

from __future__ import annotations

from datetime import date, timedelta

import duckdb
import pandas as pd
import streamlit as st

from pipeline.db import DB_PATH
from pipeline.seed import SCORECARD_SLUGS

# Expected frequency in days per frequency label
FREQUENCY_DAYS: dict[str, int] = {
    "daily": 2,       # allow 1 missed market day
    "event": 90,      # rate changes can be infrequent
    "monthly": 45,    # allow 2-week release lag
    "quarterly": 100,
    "annual": 400,
}

STALE_MULTIPLIER = 1.5


@st.cache_resource
def _get_conn():
    return duckdb.connect(str(DB_PATH), read_only=True)


@st.cache_data(ttl=3600)
def load_scorecard() -> pd.DataFrame:
    """
    Return latest value, MoM, and YoY for the top 8 scorecard indicators.
    Returns DataFrame with columns:
        slug, name, unit, category, latest_date, value, mom, yoy
    """
    conn = _get_conn()
    placeholders = ", ".join(["?" for _ in SCORECARD_SLUGS])

    latest_sql = f"""
        SELECT DISTINCT ON (i.slug)
            i.slug,
            i.name,
            i.unit,
            i.category,
            dp.date AS latest_date,
            dp.value
        FROM data_points dp
        JOIN indicators i ON i.id = dp.indicator_id
        WHERE i.slug IN ({placeholders})
          AND dp.value IS NOT NULL
        ORDER BY i.slug, dp.date DESC
    """
    latest = conn.execute(latest_sql, SCORECARD_SLUGS).df()

    if latest.empty:
        return latest

    mom_sql = f"""
        SELECT DISTINCT ON (i.slug)
            i.slug,
            dm.value AS mom
        FROM derived_metrics dm
        JOIN indicators i ON i.id = dm.indicator_id
        WHERE i.slug IN ({placeholders})
          AND dm.metric_type = 'mom'
          AND dm.value IS NOT NULL
        ORDER BY i.slug, dm.date DESC
    """
    mom = conn.execute(mom_sql, SCORECARD_SLUGS).df()

    yoy_sql = f"""
        SELECT DISTINCT ON (i.slug)
            i.slug,
            dm.value AS yoy
        FROM derived_metrics dm
        JOIN indicators i ON i.id = dm.indicator_id
        WHERE i.slug IN ({placeholders})
          AND dm.metric_type = 'yoy'
          AND dm.value IS NOT NULL
        ORDER BY i.slug, dm.date DESC
    """
    yoy = conn.execute(yoy_sql, SCORECARD_SLUGS).df()

    df = latest.merge(mom, on="slug", how="left").merge(yoy, on="slug", how="left")

    # Preserve scorecard order
    slug_order = {s: i for i, s in enumerate(SCORECARD_SLUGS)}
    df["_order"] = df["slug"].map(slug_order)
    df = df.sort_values("_order").drop(columns=["_order"]).reset_index(drop=True)
    return df


@st.cache_data(ttl=3600)
def load_staleness() -> list[dict]:
    """
    Return staleness status for all active indicators.
    Each dict: slug, name, frequency, last_success, expected_days, is_stale
    """
    conn = _get_conn()

    indicators = conn.execute(
        "SELECT slug, name, frequency FROM indicators WHERE is_active = true"
    ).fetchall()

    last_success_sql = """
        SELECT i.slug, MAX(il.finished_at)::DATE AS last_success
        FROM ingestion_log il
        JOIN indicators i ON i.id = il.indicator_id
        WHERE il.status = 'done'
        GROUP BY i.slug
    """
    success_rows = conn.execute(last_success_sql).fetchall()
    last_success_map = {slug: last for slug, last in success_rows}

    # Also check data_points for last ingested date (covers seeded/fallback data)
    last_ingested_sql = """
        SELECT i.slug, MAX(dp.date) AS last_data_date
        FROM data_points dp
        JOIN indicators i ON i.id = dp.indicator_id
        GROUP BY i.slug
    """
    ingested_rows = conn.execute(last_ingested_sql).fetchall()
    last_data_map = {slug: last for slug, last in ingested_rows}

    today = date.today()
    results = []

    for slug, name, frequency in indicators:
        expected_days = FREQUENCY_DAYS.get(frequency or "monthly", 45)
        last_success = last_success_map.get(slug) or last_data_map.get(slug)

        if last_success is None:
            is_stale = True
            days_ago = None
        else:
            if hasattr(last_success, "date"):
                last_success = last_success.date()
            days_ago = (today - last_success).days
            is_stale = days_ago > expected_days * STALE_MULTIPLIER

        results.append({
            "slug": slug,
            "name": name,
            "frequency": frequency,
            "last_success": last_success,
            "expected_days": expected_days,
            "days_ago": days_ago,
            "is_stale": is_stale,
        })

    return results


@st.cache_data(ttl=3600)
def last_updated() -> str:
    """Return the most recent ingestion timestamp as a formatted string."""
    conn = _get_conn()
    row = conn.execute(
        "SELECT MAX(ingested_at) FROM data_points"
    ).fetchone()
    if row and row[0]:
        return str(row[0])[:19] + " UTC"
    return "No data yet"
