"""
pipeline/derived.py  [US-08]

Computes YoY, MoM, and 3-month moving average for every active indicator
and stores results in derived_metrics using INSERT OR REPLACE.

Uses DuckDB window functions for efficient single-pass computation.

Run: python -m pipeline.derived
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

import duckdb

from pipeline.db import get_conn, init_schema


DERIVED_SQL = """
WITH base AS (
    SELECT
        dp.indicator_id,
        dp.date,
        dp.value,
        LAG(dp.value, 1) OVER (
            PARTITION BY dp.indicator_id
            ORDER BY dp.date
        ) AS prev_month_value,
        LAG(dp.value, 12) OVER (
            PARTITION BY dp.indicator_id
            ORDER BY dp.date
        ) AS prev_year_value,
        AVG(dp.value) OVER (
            PARTITION BY dp.indicator_id
            ORDER BY dp.date
            ROWS BETWEEN 2 PRECEDING AND CURRENT ROW
        ) AS ma_3m
    FROM data_points dp
    JOIN indicators i ON i.id = dp.indicator_id
    WHERE i.is_active = true
      AND dp.value IS NOT NULL
)
SELECT
    indicator_id,
    date,
    -- MoM %
    CASE
        WHEN prev_month_value IS NOT NULL AND prev_month_value != 0
        THEN ROUND((value - prev_month_value) / ABS(prev_month_value) * 100, 4)
        ELSE NULL
    END AS mom,
    -- YoY %
    CASE
        WHEN prev_year_value IS NOT NULL AND prev_year_value != 0
        THEN ROUND((value - prev_year_value) / ABS(prev_year_value) * 100, 4)
        ELSE NULL
    END AS yoy,
    -- 3-month moving average
    ROUND(ma_3m, 4) AS ma_3m
FROM base
"""


def compute_all_derived(conn: duckdb.DuckDBPyConnection | None = None) -> int:
    """
    Compute all derived metrics for all active indicators in one pass.
    Returns the total number of rows written to derived_metrics.
    """
    close_after = conn is None
    if conn is None:
        conn = get_conn()

    try:
        rows = conn.execute(DERIVED_SQL).fetchall()

        written = 0
        now = datetime.now(tz=timezone.utc)

        for indicator_id, dt, mom, yoy, ma_3m in rows:
            for metric_type, value in (("mom", mom), ("yoy", yoy), ("ma_3m", ma_3m)):
                if value is None:
                    continue
                conn.execute(
                    """
                    INSERT INTO derived_metrics
                        (id, indicator_id, date, metric_type, value, computed_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    ON CONFLICT (indicator_id, date, metric_type)
                    DO UPDATE SET value = excluded.value,
                                  computed_at = excluded.computed_at
                    """,
                    [str(uuid.uuid4()), indicator_id, dt, metric_type, value, now],
                )
                written += 1

        return written

    finally:
        if close_after:
            conn.close()


if __name__ == "__main__":
    init_schema()
    n = compute_all_derived()
    print(f"derived: {n} metric rows written/updated")
