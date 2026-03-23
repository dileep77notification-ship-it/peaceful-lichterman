"""
pipeline/seed.py

Idempotent seed of the indicators table.
Safe to run multiple times — uses INSERT OR IGNORE.
"""

from __future__ import annotations

import uuid

import duckdb

from pipeline.db import get_conn, init_schema

INDICATORS = [
    # RBI monetary policy (US-01)
    {
        "slug": "repo_rate",
        "name": "RBI Repo Rate",
        "category": "Monetary Policy",
        "unit": "%",
        "frequency": "event",
        "source": "RBI",
        "description": "Rate at which RBI lends to commercial banks",
    },
    {
        "slug": "reverse_repo",
        "name": "RBI Reverse Repo Rate",
        "category": "Monetary Policy",
        "unit": "%",
        "frequency": "event",
        "source": "RBI",
        "description": "Rate at which RBI borrows from commercial banks",
    },
    {
        "slug": "crr",
        "name": "Cash Reserve Ratio",
        "category": "Monetary Policy",
        "unit": "%",
        "frequency": "event",
        "source": "RBI",
        "description": "Fraction of deposits banks must hold as cash with RBI",
    },
    {
        "slug": "slr",
        "name": "Statutory Liquidity Ratio",
        "category": "Monetary Policy",
        "unit": "%",
        "frequency": "event",
        "source": "RBI",
        "description": "Fraction of deposits banks must hold in liquid assets",
    },
    # MoSPI macro releases (US-02)
    {
        "slug": "gdp_growth_yoy",
        "name": "GDP Growth Rate (YoY)",
        "category": "Growth",
        "unit": "%",
        "frequency": "quarterly",
        "source": "MoSPI",
        "description": "Year-on-year GDP growth rate at constant prices",
    },
    {
        "slug": "iip_growth_yoy",
        "name": "IIP Growth Rate (YoY)",
        "category": "Growth",
        "unit": "%",
        "frequency": "monthly",
        "source": "MoSPI",
        "description": "Index of Industrial Production year-on-year growth",
    },
    {
        "slug": "cpi_inflation",
        "name": "CPI Inflation",
        "category": "Inflation",
        "unit": "%",
        "frequency": "monthly",
        "source": "MoSPI",
        "description": "Consumer Price Index inflation (combined)",
    },
    {
        "slug": "wpi_inflation",
        "name": "WPI Inflation",
        "category": "Inflation",
        "unit": "%",
        "frequency": "monthly",
        "source": "MoSPI",
        "description": "Wholesale Price Index inflation",
    },
    # FRED global context (US-03)
    {
        "slug": "fed_funds_rate",
        "name": "US Fed Funds Rate",
        "category": "Global Monetary Policy",
        "unit": "%",
        "frequency": "monthly",
        "source": "FRED",
        "description": "US Federal Reserve target federal funds rate",
    },
    {
        "slug": "usd_inr",
        "name": "USD/INR Exchange Rate",
        "category": "Currency",
        "unit": "INR",
        "frequency": "daily",
        "source": "FRED",
        "description": "US Dollar to Indian Rupee exchange rate",
    },
    {
        "slug": "brent_crude",
        "name": "Brent Crude Oil Price",
        "category": "Commodities",
        "unit": "USD/barrel",
        "frequency": "daily",
        "source": "FRED",
        "description": "Brent crude oil spot price",
    },
    {
        "slug": "gold_usd",
        "name": "Gold Price (USD)",
        "category": "Commodities",
        "unit": "USD/troy oz",
        "frequency": "daily",
        "source": "FRED",
        "description": "Gold fixing price in USD per troy ounce",
    },
    # NSE/BSE market data (US-04)
    {
        "slug": "nifty50",
        "name": "Nifty 50 Index",
        "category": "Equity Markets",
        "unit": "points",
        "frequency": "daily",
        "source": "NSE",
        "description": "NSE Nifty 50 closing index value",
    },
    {
        "slug": "banknifty",
        "name": "Bank Nifty Index",
        "category": "Equity Markets",
        "unit": "points",
        "frequency": "daily",
        "source": "NSE",
        "description": "NSE Bank Nifty closing index value",
    },
    {
        "slug": "fii_net_flow",
        "name": "FII Net Flow",
        "category": "Fund Flows",
        "unit": "INR Cr",
        "frequency": "daily",
        "source": "NSE",
        "description": "Foreign Institutional Investor net buy/sell in equity",
    },
    {
        "slug": "dii_net_flow",
        "name": "DII Net Flow",
        "category": "Fund Flows",
        "unit": "INR Cr",
        "frequency": "daily",
        "source": "NSE",
        "description": "Domestic Institutional Investor net buy/sell in equity",
    },
]

# Scorecard top-8 slugs (used by dashboard)
SCORECARD_SLUGS = [
    "repo_rate",
    "cpi_inflation",
    "gdp_growth_yoy",
    "iip_growth_yoy",
    "usd_inr",
    "brent_crude",
    "nifty50",
    "fii_net_flow",
]


def seed(conn: duckdb.DuckDBPyConnection | None = None) -> int:
    """Insert all indicators using INSERT OR IGNORE. Returns rows inserted."""
    close_after = conn is None
    if conn is None:
        conn = get_conn()
    try:
        init_schema(conn)
        before = conn.execute("SELECT COUNT(*) FROM indicators").fetchone()[0]
        for ind in INDICATORS:
            conn.execute(
                """
                INSERT OR IGNORE INTO indicators
                    (id, slug, name, category, unit, frequency, source, description, is_active)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, true)
                """,
                [
                    str(uuid.uuid4()),
                    ind["slug"],
                    ind["name"],
                    ind.get("category"),
                    ind.get("unit"),
                    ind.get("frequency"),
                    ind.get("source"),
                    ind.get("description"),
                ],
            )
        after = conn.execute("SELECT COUNT(*) FROM indicators").fetchone()[0]
        return after - before
    finally:
        if close_after:
            conn.close()


if __name__ == "__main__":
    n = seed()
    print(f"Seeded {n} new indicator(s).")
