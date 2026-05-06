# bigin-audit/rules_engine.py
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

import config

logger = logging.getLogger(__name__)


def _elapsed_hours(last_activity_iso: Optional[str]) -> Optional[float]:
    if not last_activity_iso:
        return None
    try:
        dt = datetime.fromisoformat(last_activity_iso)
        if not dt.tzinfo:
            dt = dt.replace(tzinfo=timezone.utc)
        return (datetime.now(timezone.utc) - dt).total_seconds() / 3600
    except (ValueError, TypeError):
        return None


def evaluate_deal(deal: dict) -> dict:
    stage_category = deal.get("stage_category", "UNKNOWN")
    elapsed = _elapsed_hours(deal.get("last_activity"))

    severity = "OK"
    breach_rule: Optional[str] = None

    if stage_category == "DEAD_PIPELINE":
        severity = "DEAD_PIPELINE"
    elif stage_category not in ("WON", "UNKNOWN") and elapsed is not None:
        for rule in config.SLA_RULES:
            if rule["stage_category"] != stage_category:
                continue
            min_h = rule["min_hours"]
            max_h = rule.get("max_hours")
            if elapsed >= min_h and (max_h is None or elapsed < max_h):
                severity = rule["severity"]
                breach_rule = rule["name"]
                break

    return {
        **deal,
        "severity": severity,
        "breach_rule": breach_rule,
        "elapsed_hours": round(elapsed, 2) if elapsed is not None else None,
    }
