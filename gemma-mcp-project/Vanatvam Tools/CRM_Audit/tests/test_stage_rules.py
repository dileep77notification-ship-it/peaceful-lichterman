# bigin-audit/tests/test_stage_rules.py
from __future__ import annotations

import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from stage_mapper import normalize_deal, _parse_dt
from rules_engine import evaluate_deal


# --- stage_mapper tests ---

def test_parse_dt_iso_with_tz():
    dt = _parse_dt("2024-04-16T09:00:00+05:30")
    assert dt is not None
    assert dt.year == 2024


def test_parse_dt_none():
    assert _parse_dt(None) is None


def test_parse_dt_datetime_passthrough():
    now = datetime(2024, 1, 1, tzinfo=timezone.utc)
    assert _parse_dt(now) == now


def test_normalize_deal_extracts_fields():
    raw = {
        "id": "abc123",
        "Deal_Name": "Riverside Villa",
        "Stage": "Hot",
        "Owner": {"name": "Ravi Kumar"},
        "Account_Name": "Skyline Homes",
        "Modified_Time": "2024-04-16T09:00:00+05:30",
        "Created_Time": "2024-04-10T10:00:00+05:30",
        "Last_Activity_Time": "2024-04-16T09:00:00+05:30",
    }
    deal = normalize_deal(raw)
    assert deal["id"] == "abc123"
    assert deal["name"] == "Riverside Villa"
    assert deal["stage"] == "Hot"
    assert deal["stage_category"] == "HOT_PRE_VISIT"
    assert deal["owner"] == "Ravi Kumar"
    assert deal["project"] == "Skyline Homes"
    assert deal["last_activity"] is not None


def test_normalize_deal_unknown_stage():
    raw = {"id": "x", "Stage": "SomeNewStage", "Modified_Time": "2024-04-16T09:00:00+05:30"}
    deal = normalize_deal(raw)
    assert deal["stage_category"] == "UNKNOWN"


# --- rules_engine tests ---

def _make_deal(category: str, hours_ago: float) -> dict:
    last_activity = (
        datetime.now(timezone.utc) - timedelta(hours=hours_ago)
    ).isoformat()
    return {
        "id": "test",
        "name": "Test Deal",
        "stage": "Test",
        "stage_category": category,
        "owner": "Owner",
        "project": "Project",
        "last_activity": last_activity,
    }


def test_new_lead_ok_under_4h():
    result = evaluate_deal(_make_deal("NEW_LEAD", hours_ago=2))
    assert result["severity"] == "OK"
    assert result["breach_rule"] is None


def test_new_lead_critical_over_4h():
    result = evaluate_deal(_make_deal("NEW_LEAD", hours_ago=5))
    assert result["severity"] == "CRITICAL"
    assert result["breach_rule"] == "New lead breach"


def test_hot_pre_visit_ok_under_72h():
    result = evaluate_deal(_make_deal("HOT_PRE_VISIT", hours_ago=48))
    assert result["severity"] == "OK"


def test_hot_pre_visit_critical_over_72h():
    result = evaluate_deal(_make_deal("HOT_PRE_VISIT", hours_ago=80))
    assert result["severity"] == "CRITICAL"
    assert result["breach_rule"] == "Hot pre-visit stall"


def test_post_visit_warning_48_to_72h():
    result = evaluate_deal(_make_deal("POST_VISIT", hours_ago=60))
    assert result["severity"] == "WARNING"
    assert result["breach_rule"] == "Post-visit window"


def test_post_visit_critical_over_72h():
    result = evaluate_deal(_make_deal("POST_VISIT", hours_ago=80))
    assert result["severity"] == "CRITICAL"
    assert result["breach_rule"] == "Post-visit ghost"


def test_warm_ok_under_5d():
    result = evaluate_deal(_make_deal("WARM", hours_ago=100))  # 4.2 days
    assert result["severity"] == "OK"


def test_warm_warning_5_to_10d():
    result = evaluate_deal(_make_deal("WARM", hours_ago=150))  # 6.25 days
    assert result["severity"] == "WARNING"
    assert result["breach_rule"] == "Warm stall warning"


def test_warm_critical_over_14d():
    result = evaluate_deal(_make_deal("WARM", hours_ago=400))  # 16.7 days
    assert result["severity"] == "CRITICAL"
    assert result["breach_rule"] == "Warm stall critical"


def test_not_answering_critical_over_10d():
    result = evaluate_deal(_make_deal("NOT_ANSWERING", hours_ago=300))
    assert result["severity"] == "CRITICAL"
    assert result["breach_rule"] == "Not answering breach"


def test_advanced_nurturing_warning_over_7d():
    result = evaluate_deal(_make_deal("ADVANCED_NURTURING", hours_ago=200))
    assert result["severity"] == "WARNING"
    assert result["breach_rule"] == "Advanced nurturing stall"


def test_dead_pipeline_stage():
    result = evaluate_deal(_make_deal("DEAD_PIPELINE", hours_ago=1000))
    assert result["severity"] == "DEAD_PIPELINE"
    assert result["breach_rule"] is None


def test_won_stage_is_ok():
    result = evaluate_deal(_make_deal("WON", hours_ago=1000))
    assert result["severity"] == "OK"


def test_no_last_activity_is_ok():
    deal = {
        "id": "x",
        "stage_category": "NEW_LEAD",
        "last_activity": None,
    }
    result = evaluate_deal(deal)
    assert result["severity"] == "OK"


def test_elapsed_hours_returned():
    deal = _make_deal("NOT_ANSWERING", hours_ago=300)
    result = evaluate_deal(deal)
    assert result["elapsed_hours"] is not None
    assert 295 < result["elapsed_hours"] < 305
