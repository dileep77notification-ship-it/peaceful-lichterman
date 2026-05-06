"""
pipeline/normalise.py

Shared normalisation utilities used by all fetch scripts.
"""

from __future__ import annotations

import re
from datetime import date, datetime
from typing import Any


# ---------------------------------------------------------------------------
# Value cleaning
# ---------------------------------------------------------------------------

def clean_value(v: Any) -> float | None:
    """
    Convert a raw string or number to a float.
    Handles:
      - Comma-separated numbers: "1,23,456.78" -> 123456.78
      - Parenthesis negatives:   "(1,234.56)"  -> -1234.56
      - Percent signs:           "6.50%"       -> 6.50
      - Em-dashes / blanks:      "--", "N/A"   -> None
    """
    if v is None:
        return None
    s = str(v).strip()
    if s in ("", "--", "—", "N/A", "NA", "n/a", "-"):
        return None
    # parenthesis negative
    negative = s.startswith("(") and s.endswith(")")
    if negative:
        s = s[1:-1]
    # strip non-numeric except . and -
    s = s.replace(",", "").replace("%", "").strip()
    try:
        result = float(s)
        return -result if negative else result
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Date parsing
# ---------------------------------------------------------------------------

_DATE_FORMATS = [
    "%Y-%m-%d",
    "%d-%m-%Y",
    "%d/%m/%Y",
    "%m/%d/%Y",
    "%d-%b-%Y",   # NSE: 21-Mar-2025
    "%d-%B-%Y",   # 21-March-2025
    "%b %Y",      # Mar 2025  -> first of month
    "%B %Y",      # March 2025
    "%Y-%m",      # 2025-03   -> first of month
    "%b-%Y",      # Mar-2025
]


def parse_date(s: Any, fmt: str | None = None) -> date:
    """
    Parse a date string. If fmt is provided, use it exclusively.
    Otherwise try all known formats.
    Raises ValueError if no format matches.
    """
    if isinstance(s, (date, datetime)):
        return s.date() if isinstance(s, datetime) else s
    s = str(s).strip()
    if fmt:
        return datetime.strptime(s, fmt).date()
    for f in _DATE_FORMATS:
        try:
            return datetime.strptime(s, f).date()
        except ValueError:
            continue
    raise ValueError(f"Cannot parse date: {s!r}")


# ---------------------------------------------------------------------------
# Row builder
# ---------------------------------------------------------------------------

def to_data_point_row(
    indicator_id: str,
    dt: date,
    value: float | None,
    is_preliminary: bool = False,
    revision_number: int = 0,
    source_url: str | None = None,
) -> dict[str, Any]:
    """Return a dict matching the data_points schema (without id/ingested_at)."""
    return {
        "indicator_id": indicator_id,
        "date": dt,
        "value": value,
        "is_preliminary": is_preliminary,
        "revision_number": revision_number,
        "source_url": source_url,
    }
