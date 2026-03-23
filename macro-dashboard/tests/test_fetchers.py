"""
tests/test_fetchers.py

Parser unit tests for all four fetch modules and normalise utilities.
No network calls — all tests use fixture files or inline bytes.
"""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"


# ---------------------------------------------------------------------------
# normalise.py tests
# ---------------------------------------------------------------------------

from pipeline.normalise import clean_value, parse_date, to_data_point_row


class TestCleanValue:
    def test_plain_float(self):
        assert clean_value("6.50") == 6.50

    def test_comma_separated(self):
        assert clean_value("1,23,456.78") == pytest.approx(123456.78)

    def test_percent_stripped(self):
        assert clean_value("6.50%") == pytest.approx(6.50)

    def test_parenthesis_negative(self):
        assert clean_value("(1,234.56)") == pytest.approx(-1234.56)

    def test_dash_returns_none(self):
        assert clean_value("--") is None

    def test_na_returns_none(self):
        assert clean_value("N/A") is None

    def test_empty_string_returns_none(self):
        assert clean_value("") is None

    def test_none_input(self):
        assert clean_value(None) is None

    def test_integer_input(self):
        assert clean_value(42) == 42.0

    def test_float_input(self):
        assert clean_value(3.14) == pytest.approx(3.14)

    def test_em_dash_returns_none(self):
        assert clean_value("—") is None

    def test_negative_plain(self):
        assert clean_value("-2.5") == pytest.approx(-2.5)


class TestParseDate:
    def test_iso_format(self):
        assert parse_date("2025-03-21") == date(2025, 3, 21)

    def test_dd_mm_yyyy(self):
        assert parse_date("21-03-2025") == date(2025, 3, 21)

    def test_nse_format(self):
        assert parse_date("19-Mar-2025") == date(2025, 3, 19)

    def test_month_year(self):
        assert parse_date("Mar 2025") == date(2025, 3, 1)

    def test_yyyy_mm(self):
        assert parse_date("2025-03") == date(2025, 3, 1)

    def test_explicit_format(self):
        assert parse_date("01/2025", "%m/%Y") == date(2025, 1, 1)

    def test_date_object_passthrough(self):
        d = date(2025, 1, 15)
        assert parse_date(d) == d

    def test_invalid_raises(self):
        with pytest.raises(ValueError):
            parse_date("not-a-date")


class TestToDataPointRow:
    def test_basic_row(self):
        row = to_data_point_row("ind-001", date(2025, 3, 1), 6.5)
        assert row["indicator_id"] == "ind-001"
        assert row["date"] == date(2025, 3, 1)
        assert row["value"] == 6.5
        assert row["is_preliminary"] is False
        assert row["revision_number"] == 0

    def test_preliminary_flag(self):
        row = to_data_point_row("ind-001", date(2025, 3, 1), 6.5, is_preliminary=True)
        assert row["is_preliminary"] is True

    def test_none_value_allowed(self):
        row = to_data_point_row("ind-001", date(2025, 3, 1), None)
        assert row["value"] is None


# ---------------------------------------------------------------------------
# fetch_fred.py parser tests
# ---------------------------------------------------------------------------

from pipeline.fetch_fred import parse as fred_parse


class TestFredParser:
    def test_parses_observations(self):
        raw = (FIXTURES / "fred_fed_funds.json").read_bytes()
        pairs = fred_parse(raw)
        assert len(pairs) == 10  # one "." value excluded

    def test_dot_value_excluded(self):
        raw = json.dumps({
            "observations": [
                {"date": "2025-01-01", "value": "."},
                {"date": "2025-02-01", "value": "5.33"},
            ]
        }).encode()
        pairs = fred_parse(raw)
        assert len(pairs) == 1
        assert pairs[0][1] == pytest.approx(5.33)

    def test_correct_date_parsing(self):
        raw = (FIXTURES / "fred_fed_funds.json").read_bytes()
        pairs = fred_parse(raw)
        dates = [p[0] for p in pairs]
        assert date(2025, 1, 1) in dates
        assert date(2024, 12, 1) in dates

    def test_empty_observations(self):
        raw = json.dumps({"observations": []}).encode()
        assert fred_parse(raw) == []

    def test_values_are_floats(self):
        raw = (FIXTURES / "fred_fed_funds.json").read_bytes()
        pairs = fred_parse(raw)
        for _, v in pairs:
            assert isinstance(v, float)


# ---------------------------------------------------------------------------
# fetch_mospi.py parser tests
# ---------------------------------------------------------------------------

from pipeline.fetch_mospi import DATASETS, parse as mospi_parse


class TestMospiParser:
    @pytest.fixture
    def cpi_dataset(self):
        return next(d for d in DATASETS if d["slug"] == "cpi_inflation")

    def test_parses_cpi_records(self, cpi_dataset):
        raw = (FIXTURES / "mospi_cpi.json").read_bytes()
        pairs = mospi_parse(raw, cpi_dataset)
        assert len(pairs) == 13

    def test_dates_normalised_to_first_of_month(self, cpi_dataset):
        raw = (FIXTURES / "mospi_cpi.json").read_bytes()
        pairs = mospi_parse(raw, cpi_dataset)
        for dt, _ in pairs:
            assert dt.day == 1

    def test_correct_value(self, cpi_dataset):
        raw = (FIXTURES / "mospi_cpi.json").read_bytes()
        pairs = mospi_parse(raw, cpi_dataset)
        pair_map = {dt: v for dt, v in pairs}
        assert pair_map[date(2025, 1, 1)] == pytest.approx(4.31)

    def test_empty_records(self, cpi_dataset):
        raw = json.dumps({"records": []}).encode()
        assert mospi_parse(raw, cpi_dataset) == []


# ---------------------------------------------------------------------------
# fetch_nse.py parser tests
# ---------------------------------------------------------------------------

from pipeline.fetch_nse import parse_fii_dii, parse_index


class TestNseFiiDiiParser:
    def test_parses_net_flows(self):
        raw = (FIXTURES / "nse_fii_dii.json").read_bytes()
        result = parse_fii_dii(raw)
        assert "fii_net_flow" in result
        assert "dii_net_flow" in result

    def test_fii_net_flow_calculation(self):
        raw = (FIXTURES / "nse_fii_dii.json").read_bytes()
        result = parse_fii_dii(raw)
        fii = {dt: v for dt, v in result["fii_net_flow"]}
        # 5200.50 - 7042.80 = -1842.30
        assert fii[date(2025, 3, 19)] == pytest.approx(-1842.30, rel=1e-3)

    def test_dii_net_flow_calculation(self):
        raw = (FIXTURES / "nse_fii_dii.json").read_bytes()
        result = parse_fii_dii(raw)
        dii = {dt: v for dt, v in result["dii_net_flow"]}
        # 8100.20 - 5994.80 = 2105.40
        assert dii[date(2025, 3, 19)] == pytest.approx(2105.40, rel=1e-3)

    def test_invalid_row_skipped(self):
        raw = (FIXTURES / "nse_fii_dii.json").read_bytes()
        result = parse_fii_dii(raw)
        # INVALID date row and "abc" values should be skipped
        all_dates = [dt for dt, _ in result["fii_net_flow"]]
        assert len(all_dates) == 4  # only 4 valid rows

    def test_empty_list(self):
        result = parse_fii_dii(b"[]")
        assert result["fii_net_flow"] == []
        assert result["dii_net_flow"] == []


# ---------------------------------------------------------------------------
# fetch_rbi.py parser tests
# ---------------------------------------------------------------------------

from pipeline.fetch_rbi import parse as rbi_parse, FALLBACK_RATES


class TestRbiParser:
    def test_fallback_rates_have_all_slugs(self):
        for slug in ("repo_rate", "reverse_repo", "crr", "slr"):
            assert slug in FALLBACK_RATES

    def test_parse_returns_list(self):
        # Minimal HTML with a rate table
        html = b"""
        <html><body>
        <table>
          <tr><td>Policy Repo Rate</td><td>6.50</td><td>08-Feb-2024</td></tr>
          <tr><td>Cash Reserve Ratio (CRR)</td><td>4.00</td><td>08-Feb-2024</td></tr>
        </table>
        </body></html>
        """
        result = rbi_parse(html)
        slugs = {r["slug"] for r in result}
        assert "repo_rate" in slugs

    def test_parse_empty_html(self):
        result = rbi_parse(b"<html><body></body></html>")
        assert isinstance(result, list)

    def test_parse_value_type(self):
        html = b"""
        <html><body>
        <table>
          <tr><td>Repo Rate</td><td>6.50</td></tr>
        </table>
        </body></html>
        """
        result = rbi_parse(html)
        for r in result:
            assert isinstance(r["value"], float)


# ---------------------------------------------------------------------------
# Idempotency integration test
# ---------------------------------------------------------------------------

import duckdb
from pipeline.db import init_schema, upsert_points
from pipeline.seed import seed as seed_db


def test_upsert_idempotency_integration(tmp_path):
    """Running upsert twice with identical rows produces exactly one row per (indicator_id, date)."""
    db_path = tmp_path / "test.duckdb"
    conn = duckdb.connect(str(db_path))
    init_schema(conn)
    seed_db(conn)

    iid = conn.execute(
        "SELECT id FROM indicators WHERE slug = 'cpi_inflation'"
    ).fetchone()[0]

    rows = [
        {"indicator_id": iid, "date": date(2025, 1, 1), "value": 4.31},
        {"indicator_id": iid, "date": date(2024, 12, 1), "value": 5.22},
    ]

    w1 = upsert_points(conn, rows)
    w2 = upsert_points(conn, rows)

    assert w1 == 2
    assert w2 == 0

    count = conn.execute("SELECT COUNT(*) FROM data_points").fetchone()[0]
    assert count == 2
    conn.close()
