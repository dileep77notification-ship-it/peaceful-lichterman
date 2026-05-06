"""
pipeline/fetch_fred.py  [US-03]

Fetches global macro indicators from the FRED API (free tier):
  - US Fed Funds Rate   (FEDFUNDS)
  - USD/INR Rate        (DEXINUS)
  - Brent Crude Oil     (DCOILBRENTEU)
  - Gold Price USD      (GOLDAMGBD228NLBM)

Requires FRED_API_KEY environment variable (or .env file).
Free tier allows 120 requests/minute.

Run: python -m pipeline.fetch_fred
"""

from __future__ import annotations

import json
import os
from datetime import date, timedelta
from pathlib import Path
from typing import Any

import httpx
from dotenv import load_dotenv
from tenacity import retry, stop_after_attempt, wait_exponential

from pipeline.db import get_conn, init_schema, log_done, log_fail, log_start, save_raw, upsert_points
from pipeline.normalise import clean_value, parse_date, to_data_point_row
from pipeline.seed import seed

load_dotenv()

FRED_BASE = "https://api.stlouisfed.org/fred/series/observations"

# Map our slugs to FRED series IDs
FRED_SERIES: dict[str, dict[str, Any]] = {
    "fed_funds_rate": {
        "series_id": "FEDFUNDS",
        "frequency": "m",
        "units": "lin",
    },
    "usd_inr": {
        "series_id": "DEXINUS",
        "frequency": "d",
        "units": "lin",
    },
    "brent_crude": {
        "series_id": "DCOILBRENTEU",
        "frequency": "d",
        "units": "lin",
    },
    "gold_usd": {
        "series_id": "GOLDAMGBD228NLBM",
        "frequency": "d",
        "units": "lin",
    },
}

# Fallback demo data for when FRED_API_KEY is not set
FALLBACK_DATA: dict[str, list[tuple[date, float]]] = {
    "fed_funds_rate": [
        (date(2025, 1, 1), 5.33),
        (date(2024, 12, 1), 5.33),
        (date(2024, 11, 1), 5.33),
        (date(2024, 10, 1), 5.33),
        (date(2024, 9, 1), 5.33),
        (date(2024, 6, 1), 5.33),
        (date(2024, 3, 1), 5.33),
        (date(2023, 12, 1), 5.33),
    ],
    "usd_inr": [
        (date(2025, 3, 18), 86.50),
        (date(2025, 3, 17), 86.45),
        (date(2025, 3, 14), 86.60),
        (date(2025, 1, 1), 85.80),
        (date(2024, 12, 1), 84.90),
        (date(2024, 9, 1), 83.95),
        (date(2024, 6, 1), 83.40),
        (date(2024, 3, 1), 82.90),
        (date(2023, 12, 1), 83.20),
    ],
    "brent_crude": [
        (date(2025, 3, 18), 72.10),
        (date(2025, 3, 17), 72.50),
        (date(2025, 1, 1), 76.20),
        (date(2024, 12, 1), 73.80),
        (date(2024, 9, 1), 78.50),
        (date(2024, 6, 1), 85.20),
        (date(2024, 3, 1), 83.60),
        (date(2023, 12, 1), 77.40),
    ],
    "gold_usd": [
        (date(2025, 3, 18), 3040.00),
        (date(2025, 3, 17), 3020.00),
        (date(2025, 1, 1), 2665.00),
        (date(2024, 12, 1), 2625.00),
        (date(2024, 9, 1), 2480.00),
        (date(2024, 6, 1), 2330.00),
        (date(2024, 3, 1), 2160.00),
        (date(2023, 12, 1), 2050.00),
    ],
}


@retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=1, min=2, max=30))
def _fetch_series(series_id: str, api_key: str, observation_start: str) -> bytes:
    params = {
        "series_id": series_id,
        "api_key": api_key,
        "file_type": "json",
        "observation_start": observation_start,
        "sort_order": "asc",
    }
    resp = httpx.get(FRED_BASE, params=params, timeout=30)
    resp.raise_for_status()
    return resp.content


def parse(raw_bytes: bytes) -> list[tuple[date, float]]:
    """Parse FRED observations JSON into (date, value) pairs."""
    data = json.loads(raw_bytes)
    results = []
    for obs in data.get("observations", []):
        val_str = obs.get("value", ".")
        if val_str == ".":
            continue
        val = clean_value(val_str)
        if val is None:
            continue
        try:
            dt = parse_date(obs["date"], "%Y-%m-%d")
        except (ValueError, KeyError):
            continue
        results.append((dt, val))
    return results


def _get_indicator_id(conn, slug: str) -> str | None:
    row = conn.execute(
        "SELECT id FROM indicators WHERE slug = ?", [slug]
    ).fetchone()
    return row[0] if row else None


def run() -> None:
    conn = get_conn()
    init_schema(conn)
    seed(conn)

    api_key = os.getenv("FRED_API_KEY", "")
    job_id = log_start(conn, source="FRED")
    total_written = 0
    combined_raw: dict[str, Any] = {}

    # Fetch last 3 years of data on each run (idempotent)
    obs_start = (date.today() - timedelta(days=3 * 365)).isoformat()

    try:
        for slug, cfg in FRED_SERIES.items():
            iid = _get_indicator_id(conn, slug)
            if iid is None:
                continue

            if not api_key:
                print(f"  {slug}: no FRED_API_KEY set, using fallback demo data.")
                pairs = FALLBACK_DATA.get(slug, [])
                combined_raw[slug] = "FALLBACK: no API key"
            else:
                try:
                    raw_bytes = _fetch_series(cfg["series_id"], api_key, obs_start)
                    combined_raw[slug] = raw_bytes.decode("utf-8", errors="replace")
                    pairs = parse(raw_bytes)
                except Exception as e:
                    print(f"  {slug}: FRED fetch failed ({e}), using fallback.")
                    pairs = FALLBACK_DATA.get(slug, [])
                    combined_raw[slug] = f"FALLBACK: {e}"

            rows = [
                to_data_point_row(
                    indicator_id=iid,
                    dt=dt,
                    value=val,
                    source_url=f"https://fred.stlouisfed.org/series/{cfg['series_id']}",
                )
                for dt, val in pairs
            ]
            written = upsert_points(conn, rows)
            total_written += written
            print(f"  {slug}: {written} rows written, {len(rows) - written} skipped")

        raw_path = save_raw(
            "fred_combined",
            json.dumps(combined_raw, indent=2).encode(),
            "json",
        )
        log_done(conn, job_id, rows_written=total_written, raw_path=raw_path)
        print(f"fetch_fred: {total_written} total rows written")

    except Exception as exc:
        log_fail(conn, job_id, error=str(exc))
        conn.close()
        raise
    finally:
        conn.close()


if __name__ == "__main__":
    run()
