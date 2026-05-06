# bigin-audit/tests/test_state_manager.py
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

# Insert bigin-audit/ on path before patching config
sys.path.insert(0, str(Path(__file__).parent.parent))

import config

_TMP = Path(__file__).parent / "_tmp_state"

config.LAST_RUN_FILE = _TMP / "last_run.json"
config.SNAPSHOT_FILE = _TMP / "snapshot.json"
config.HISTORY_FILE = _TMP / "history.jsonl"


@pytest.fixture(autouse=True)
def clean():
    _TMP.mkdir(exist_ok=True)
    for f in [config.LAST_RUN_FILE, config.SNAPSHOT_FILE, config.HISTORY_FILE]:
        f.unlink(missing_ok=True)
    yield
    for f in [config.LAST_RUN_FILE, config.SNAPSHOT_FILE, config.HISTORY_FILE]:
        f.unlink(missing_ok=True)


from state_manager import StateManager  # noqa: E402 — after path/config setup


def test_load_last_run_none_when_missing():
    assert StateManager().load_last_run() is None


def test_save_and_reload_last_run():
    sm = StateManager()
    dt = datetime(2024, 4, 16, 9, 0, 0, tzinfo=timezone.utc)
    sm.save_last_run(dt)
    assert sm.load_last_run() == dt


def test_load_snapshot_empty_when_missing():
    assert StateManager().load_snapshot() == []


def test_save_and_reload_snapshot():
    sm = StateManager()
    deals = [{"id": "1", "name": "A"}, {"id": "2", "name": "B"}]
    sm.save_snapshot(deals)
    assert sm.load_snapshot() == deals


def test_merge_adds_new_deal():
    sm = StateManager()
    existing = [{"id": "1", "severity": "OK"}]
    delta = [{"id": "2", "severity": "CRITICAL"}]
    merged = sm.merge_snapshot(existing, delta)
    assert {d["id"] for d in merged} == {"1", "2"}


def test_merge_replaces_existing():
    sm = StateManager()
    existing = [{"id": "1", "severity": "OK"}]
    delta = [{"id": "1", "severity": "CRITICAL"}]
    merged = sm.merge_snapshot(existing, delta)
    assert len(merged) == 1
    assert merged[0]["severity"] == "CRITICAL"


def test_detect_new_deal():
    sm = StateManager()
    old = [{"id": "1", "severity": "OK"}]
    new = [{"id": "1", "severity": "OK"}, {"id": "2", "severity": "CRITICAL"}]
    changes = sm.detect_changes(old, new)
    assert len(changes["new"]) == 1
    assert changes["new"][0]["id"] == "2"
    assert changes["updated"] == []


def test_detect_severity_change():
    sm = StateManager()
    old = [{"id": "1", "severity": "OK"}]
    new = [{"id": "1", "severity": "CRITICAL"}]
    changes = sm.detect_changes(old, new)
    assert len(changes["updated"]) == 1
    assert changes["new"] == []


def test_detect_resolved():
    sm = StateManager()
    old = [{"id": "1", "severity": "CRITICAL"}]
    new = [{"id": "1", "severity": "OK"}]
    changes = sm.detect_changes(old, new)
    assert len(changes["resolved"]) == 1


def test_append_history_writes_jsonl():
    sm = StateManager()
    sm.append_history({"ts": "2024-04-16", "total": 10})
    sm.append_history({"ts": "2024-04-17", "total": 15})
    lines = config.HISTORY_FILE.read_text().strip().split("\n")
    assert len(lines) == 2
    assert json.loads(lines[1])["total"] == 15
