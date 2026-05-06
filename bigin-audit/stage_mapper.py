# bigin-audit/stage_mapper.py
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

import config

logger = logging.getLogger(__name__)

_DATETIME_FORMATS = [
    "%Y-%m-%dT%H:%M:%S%z",
    "%Y-%m-%dT%H:%M:%S.%f%z",
    "%Y-%m-%dT%H:%M:%S",
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d",
]


def _parse_dt(value: str | datetime | None) -> Optional[datetime]:
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    for fmt in _DATETIME_FORMATS:
        try:
            dt = datetime.strptime(value, fmt)
            return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    logger.warning("Could not parse datetime: %r", value)
    return None


def normalize_deal(raw: dict) -> dict:
    stage = raw.get("Stage", raw.get("stage", ""))
    stage_category = config.STAGE_CATEGORY_MAP.get(stage, "UNKNOWN")

    owner_raw = raw.get("Owner", {})
    owner = (
        owner_raw.get("name", str(owner_raw))
        if isinstance(owner_raw, dict)
        else str(owner_raw)
    )

    last_activity_dt = _parse_dt(
        raw.get("Last_Activity_Time")
        or raw.get("Modified_Time")
        or raw.get("Created_Time")
    )

    def _iso(field: str) -> Optional[str]:
        dt = _parse_dt(raw.get(field))
        return dt.isoformat() if dt else None

    return {
        "id": str(raw.get("id", raw.get("Id", ""))),
        "name": raw.get("Deal_Name", raw.get("Name", raw.get("name", ""))),
        "stage": stage,
        "stage_category": stage_category,
        "owner": owner,
        "project": raw.get("Account_Name", raw.get("Project", raw.get("project", ""))),
        "category": raw.get("Category", raw.get("Lead_Category", "")),
        "last_activity": last_activity_dt.isoformat() if last_activity_dt else None,
        "created_time": _iso("Created_Time"),
        "modified_time": _iso("Modified_Time"),
        "amount": raw.get("Amount"),
    }
