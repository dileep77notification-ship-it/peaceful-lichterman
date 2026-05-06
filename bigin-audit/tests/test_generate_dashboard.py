# bigin-audit/tests/test_generate_dashboard.py
from __future__ import annotations

import sys
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from generate_dashboard import generate_dashboard


_DEALS = [
    {
        "id": "1", "name": "Villa A", "stage": "Hot", "stage_category": "HOT_PRE_VISIT",
        "owner": "Ravi", "project": "Skyline", "category": "Investor", "severity": "CRITICAL",
        "breach_rule": "Hot pre-visit stall", "elapsed_hours": 80.0,
        "last_activity": "2024-04-13T09:00:00+00:00", "created_time": "2024-04-01T09:00:00+00:00",
    },
    {
        "id": "2", "name": "Plot B", "stage": "Warm", "stage_category": "WARM",
        "owner": "Priya", "project": "Misty Hills", "category": "Buyer", "severity": "WARNING",
        "breach_rule": "Warm stall warning", "elapsed_hours": 150.0,
        "last_activity": "2024-04-10T09:00:00+00:00", "created_time": "2024-03-01T09:00:00+00:00",
    },
]
_RUN_TIME = datetime(2024, 4, 16, 9, 0, 0, tzinfo=timezone.utc)


def test_returns_string():
    html = generate_dashboard(_DEALS, _RUN_TIME)
    assert isinstance(html, str)
    assert len(html) > 1000


def test_contains_chart_js():
    html = generate_dashboard(_DEALS, _RUN_TIME)
    assert "chart.js" in html.lower()


def test_contains_embedded_data():
    html = generate_dashboard(_DEALS, _RUN_TIME)
    assert "Villa A" in html
    assert "Plot B" in html


def test_contains_filter_elements():
    html = generate_dashboard(_DEALS, _RUN_TIME)
    for filt in ["project", "severity", "owner", "search"]:
        assert filt in html.lower()


def test_contains_all_four_chart_canvases():
    html = generate_dashboard(_DEALS, _RUN_TIME)
    assert html.count("<canvas") >= 4


def test_contains_table():
    html = generate_dashboard(_DEALS, _RUN_TIME)
    assert "<table" in html.lower()
    assert "<th" in html.lower()


def test_run_timestamp_in_html():
    html = generate_dashboard(_DEALS, _RUN_TIME)
    assert "2024-04-16" in html
