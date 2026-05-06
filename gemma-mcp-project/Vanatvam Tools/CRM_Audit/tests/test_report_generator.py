# bigin-audit/tests/test_report_generator.py
from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from report_generator import generate_markdown_report


def _sample_deals() -> list[dict]:
    return [
        {
            "id": "1", "name": "Riverside Villa", "stage": "Hot",
            "stage_category": "HOT_PRE_VISIT", "owner": "Ravi Kumar",
            "project": "Skyline", "severity": "CRITICAL",
            "breach_rule": "Hot pre-visit stall", "elapsed_hours": 80.5,
            "last_activity": "2024-04-13T09:00:00+00:00",
        },
        {
            "id": "2", "name": "Hill Retreat", "stage": "Warm",
            "stage_category": "WARM", "owner": "Priya S",
            "project": "Misty Hills", "severity": "WARNING",
            "breach_rule": "Warm stall warning", "elapsed_hours": 150.0,
            "last_activity": "2024-04-10T09:00:00+00:00",
        },
        {
            "id": "3", "name": "Beach House", "stage": "Won",
            "stage_category": "WON", "owner": "Ravi Kumar",
            "project": "Skyline", "severity": "OK",
            "breach_rule": None, "elapsed_hours": 5.0,
            "last_activity": "2024-04-16T09:00:00+00:00",
        },
    ]


def _empty_changes() -> dict:
    return {"new": [], "updated": [], "resolved": []}


def test_report_contains_header():
    run_time = datetime(2024, 4, 16, 9, 0, 0, tzinfo=timezone.utc)
    md = generate_markdown_report(_sample_deals(), _empty_changes(), run_time)
    assert "# Vanatvam CRM Audit" in md
    assert "2024-04-16" in md


def test_report_contains_summary_table():
    run_time = datetime(2024, 4, 16, 9, 0, 0, tzinfo=timezone.utc)
    md = generate_markdown_report(_sample_deals(), _empty_changes(), run_time)
    assert "Total Deals" in md
    assert "CRITICAL" in md
    assert "WARNING" in md


def test_report_lists_critical_deal():
    run_time = datetime(2024, 4, 16, 9, 0, 0, tzinfo=timezone.utc)
    md = generate_markdown_report(_sample_deals(), _empty_changes(), run_time)
    assert "Riverside Villa" in md
    assert "Ravi Kumar" in md


def test_report_shows_new_deals_section():
    changes = {"new": [_sample_deals()[0]], "updated": [], "resolved": []}
    run_time = datetime(2024, 4, 16, 9, 0, 0, tzinfo=timezone.utc)
    md = generate_markdown_report(_sample_deals(), changes, run_time)
    assert "new" in md.lower() or "New" in md


def test_report_shows_resolved_section():
    changes = {"new": [], "updated": [], "resolved": [_sample_deals()[0]]}
    run_time = datetime(2024, 4, 16, 9, 0, 0, tzinfo=timezone.utc)
    md = generate_markdown_report(_sample_deals(), changes, run_time)
    assert "resolved" in md.lower() or "Resolved" in md


def test_narrative_included_if_present():
    deals = _sample_deals()
    deals[0]["narrative"] = "This deal has been stalled for over 3 days."
    run_time = datetime(2024, 4, 16, 9, 0, 0, tzinfo=timezone.utc)
    md = generate_markdown_report(deals, _empty_changes(), run_time)
    assert "stalled for over 3 days" in md
