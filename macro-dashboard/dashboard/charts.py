"""
dashboard/charts.py

Data loading functions for the multi-indicator chart panel.
All functions are decorated with @st.cache_data for performance.
"""

from __future__ import annotations

from datetime import date

import duckdb
import pandas as pd
import streamlit as st

from pipeline.db import DB_PATH


@st.cache_resource
def get_conn():
    return duckdb.connect(str(DB_PATH), read_only=True)


@st.cache_data(ttl=3600)
def load_indicator_list() -> pd.DataFrame:
    """Return all active indicators as a DataFrame."""
    conn = get_conn()
    return conn.execute(
        """
        SELECT slug, name, category, unit, frequency
        FROM indicators
        WHERE is_active = true
        ORDER BY category, name
        """
    ).df()


@st.cache_data(ttl=3600)
def load_series(
    indicator_slugs: list[str],
    date_from: date,
    date_to: date,
) -> pd.DataFrame:
    """
    Load raw data_points for the selected indicators and date range.
    Returns DataFrame with columns: date, slug, name, value, unit.
    Caps at 500 points per indicator for performance.
    """
    if not indicator_slugs:
        return pd.DataFrame(columns=["date", "slug", "name", "value", "unit"])

    conn = get_conn()
    placeholders = ", ".join(["?" for _ in indicator_slugs])
    query = f"""
        SELECT
            dp.date,
            i.slug,
            i.name,
            dp.value,
            i.unit
        FROM data_points dp
        JOIN indicators i ON i.id = dp.indicator_id
        WHERE i.slug IN ({placeholders})
          AND dp.date BETWEEN ? AND ?
          AND dp.value IS NOT NULL
        ORDER BY i.slug, dp.date
    """
    params = indicator_slugs + [date_from, date_to]
    df = conn.execute(query, params).df()

    # Downsample per indicator if over 500 points
    if len(df) > 0:
        parts = []
        for slug in df["slug"].unique():
            sub = df[df["slug"] == slug].reset_index(drop=True)
            if len(sub) > 500:
                step = max(1, len(sub) // 500)
                sub = sub.iloc[::step]
            parts.append(sub)
        df = pd.concat(parts, ignore_index=True)

    return df


@st.cache_data(ttl=3600)
def load_derived(
    indicator_slugs: list[str],
    metric_type: str,
    date_from: date,
    date_to: date,
) -> pd.DataFrame:
    """
    Load derived_metrics for the selected indicators, metric type, and date range.
    Returns DataFrame with columns: date, slug, name, value, unit.
    """
    if not indicator_slugs:
        return pd.DataFrame(columns=["date", "slug", "name", "value", "unit"])

    conn = get_conn()
    placeholders = ", ".join(["?" for _ in indicator_slugs])
    query = f"""
        SELECT
            dm.date,
            i.slug,
            i.name,
            dm.value,
            CASE
                WHEN dm.metric_type IN ('mom', 'yoy') THEN '%'
                ELSE i.unit
            END AS unit
        FROM derived_metrics dm
        JOIN indicators i ON i.id = dm.indicator_id
        WHERE i.slug IN ({placeholders})
          AND dm.metric_type = ?
          AND dm.date BETWEEN ? AND ?
          AND dm.value IS NOT NULL
        ORDER BY i.slug, dm.date
    """
    params = indicator_slugs + [metric_type, date_from, date_to]
    return conn.execute(query, params).df()
