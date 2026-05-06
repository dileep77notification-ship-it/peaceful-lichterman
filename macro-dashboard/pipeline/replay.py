"""
pipeline/replay.py  [US-13]

CLI tool to re-parse a saved raw file and re-write data_points.
Useful when a parser was buggy and you need to fix without re-fetching.

Usage:
    python pipeline/replay.py --indicator <slug> --date <YYYYMMDD>

Example:
    python pipeline/replay.py --indicator cpi_inflation --date 20250321
"""

from __future__ import annotations

import argparse
import importlib
import sys
from datetime import date
from pathlib import Path


def resolve_raw_path(slug: str, run_date: date) -> Path:
    """Find the raw file for a given slug and date."""
    raw_root = Path(__file__).parent.parent / "raw" / run_date.isoformat()
    # Accept any extension
    candidates = list(raw_root.glob(f"{slug}.*")) + list(raw_root.glob(f"*{slug}*"))
    if not candidates:
        raise FileNotFoundError(
            f"No raw file found for slug='{slug}' on {run_date.isoformat()}.\n"
            f"Looked in: {raw_root}"
        )
    # Prefer exact slug match
    for c in candidates:
        if c.stem == slug:
            return c
    return candidates[0]


def get_fetcher_module(slug: str):
    """
    Return the fetch module that owns the given indicator slug.
    Each fetch module exposes a parse() function.
    """
    slug_to_module = {
        # RBI
        "repo_rate": "pipeline.fetch_rbi",
        "reverse_repo": "pipeline.fetch_rbi",
        "crr": "pipeline.fetch_rbi",
        "slr": "pipeline.fetch_rbi",
        # MoSPI
        "gdp_growth_yoy": "pipeline.fetch_mospi",
        "iip_growth_yoy": "pipeline.fetch_mospi",
        "cpi_inflation": "pipeline.fetch_mospi",
        "wpi_inflation": "pipeline.fetch_mospi",
        # FRED
        "fed_funds_rate": "pipeline.fetch_fred",
        "usd_inr": "pipeline.fetch_fred",
        "brent_crude": "pipeline.fetch_fred",
        "gold_usd": "pipeline.fetch_fred",
        # NSE
        "nifty50": "pipeline.fetch_nse",
        "banknifty": "pipeline.fetch_nse",
        "fii_net_flow": "pipeline.fetch_nse",
        "dii_net_flow": "pipeline.fetch_nse",
    }
    module_name = slug_to_module.get(slug)
    if module_name is None:
        raise ValueError(
            f"Unknown indicator slug: '{slug}'.\n"
            f"Known slugs: {sorted(slug_to_module)}"
        )
    return importlib.import_module(module_name)


def replay(slug: str, run_date: date) -> int:
    """
    Re-parse a saved raw file and upsert data_points.
    Returns number of rows written.
    """
    from pipeline.db import get_conn, init_schema, upsert_points
    from pipeline.normalise import to_data_point_row
    from pipeline.seed import seed

    raw_path = resolve_raw_path(slug, run_date)
    print(f"Replaying: {raw_path}")

    module = get_fetcher_module(slug)
    raw_bytes = raw_path.read_bytes()

    conn = get_conn()
    init_schema(conn)
    seed(conn)

    iid_row = conn.execute(
        "SELECT id FROM indicators WHERE slug = ?", [slug]
    ).fetchone()
    if iid_row is None:
        conn.close()
        raise ValueError(f"Indicator '{slug}' not found in database.")
    iid = iid_row[0]

    # Each module exposes parse(). For MoSPI and NSE combined files,
    # we need special handling.
    import json

    module_name = module.__name__

    rows = []

    if module_name == "pipeline.fetch_rbi":
        parsed = module.parse(raw_bytes)
        for item in parsed:
            if item["slug"] == slug:
                rows.append(
                    to_data_point_row(iid, item["effective_date"], item["value"])
                )

    elif module_name == "pipeline.fetch_mospi":
        # Combined JSON: find the slug's dataset config
        dataset = next(
            (d for d in module.DATASETS if d["slug"] == slug), None
        )
        if dataset is None:
            conn.close()
            raise ValueError(f"No MoSPI dataset config for slug '{slug}'")
        # The combined raw file stores each slug's response under its key
        try:
            combined = json.loads(raw_bytes)
            slug_raw = combined.get(slug, "")
            if isinstance(slug_raw, str) and slug_raw.startswith("FALLBACK"):
                print(f"  Raw file contains fallback marker for {slug}, nothing to replay.")
                conn.close()
                return 0
            pairs = module.parse(slug_raw.encode(), dataset)
        except Exception:
            pairs = module.parse(raw_bytes, dataset)
        rows = [to_data_point_row(iid, dt, val) for dt, val in pairs]

    elif module_name == "pipeline.fetch_fred":
        try:
            combined = json.loads(raw_bytes)
            slug_raw = combined.get(slug, "")
            if isinstance(slug_raw, str) and slug_raw.startswith("FALLBACK"):
                print(f"  Raw file contains fallback marker for {slug}, nothing to replay.")
                conn.close()
                return 0
            pairs = module.parse(slug_raw.encode())
        except Exception:
            pairs = module.parse(raw_bytes)
        rows = [to_data_point_row(iid, dt, val) for dt, val in pairs]

    elif module_name == "pipeline.fetch_nse":
        combined = json.loads(raw_bytes)
        if slug in ("nifty50", "banknifty"):
            slug_raw = combined.get(slug, "{}")
            pairs = module.parse_index(slug_raw.encode() if isinstance(slug_raw, str) else json.dumps(slug_raw).encode())
        else:
            fii_dii_raw = combined.get("fii_dii", "[]")
            flow_data = module.parse_fii_dii(
                fii_dii_raw.encode() if isinstance(fii_dii_raw, str) else json.dumps(fii_dii_raw).encode()
            )
            pairs = flow_data.get(slug, [])
        rows = [to_data_point_row(iid, dt, val) for dt, val in pairs]

    written = upsert_points(conn, rows)
    conn.close()
    return written


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Re-parse a saved raw file and re-write data_points."
    )
    parser.add_argument(
        "--indicator", required=True,
        help="Indicator slug (e.g. cpi_inflation, repo_rate)"
    )
    parser.add_argument(
        "--date", required=True,
        help="Date of the raw file in YYYYMMDD format"
    )
    args = parser.parse_args()

    try:
        run_date = date.fromisoformat(
            f"{args.date[:4]}-{args.date[4:6]}-{args.date[6:]}"
        )
    except (ValueError, IndexError):
        print(f"Error: invalid date '{args.date}'. Use YYYYMMDD format.")
        sys.exit(1)

    try:
        written = replay(args.indicator, run_date)
        print(f"Replay complete: {written} rows written for '{args.indicator}' on {run_date}.")
    except (FileNotFoundError, ValueError) as e:
        print(f"Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
