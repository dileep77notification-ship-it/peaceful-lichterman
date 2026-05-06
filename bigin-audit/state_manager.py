# bigin-audit/state_manager.py
from __future__ import annotations

import json
import logging
from datetime import datetime
from typing import Optional

import config

logger = logging.getLogger(__name__)


class StateManager:
    def load_last_run(self) -> Optional[datetime]:
        if not config.LAST_RUN_FILE.exists():
            return None
        data = json.loads(config.LAST_RUN_FILE.read_text(encoding="utf-8"))
        return datetime.fromisoformat(data["last_run_utc"])

    def save_last_run(self, dt: datetime) -> None:
        config.LAST_RUN_FILE.parent.mkdir(parents=True, exist_ok=True)
        config.LAST_RUN_FILE.write_text(
            json.dumps({"last_run_utc": dt.isoformat()}, indent=2),
            encoding="utf-8",
        )

    def load_snapshot(self) -> list[dict]:
        if not config.SNAPSHOT_FILE.exists():
            return []
        return json.loads(config.SNAPSHOT_FILE.read_text(encoding="utf-8"))

    def save_snapshot(self, deals: list[dict]) -> None:
        config.SNAPSHOT_FILE.parent.mkdir(parents=True, exist_ok=True)
        config.SNAPSHOT_FILE.write_text(
            json.dumps(deals, indent=2, default=str),
            encoding="utf-8",
        )

    def merge_snapshot(self, existing: list[dict], delta: list[dict]) -> list[dict]:
        index = {d["id"]: d for d in existing}
        for deal in delta:
            index[deal["id"]] = deal
        return list(index.values())

    def detect_changes(self, old_deals: list[dict], new_deals: list[dict]) -> dict:
        old_index = {d["id"]: d for d in old_deals}
        new_index = {d["id"]: d for d in new_deals}

        new = [d for did, d in new_index.items() if did not in old_index]
        new_ids = {d["id"] for d in new}
        updated = [
            d
            for did, d in new_index.items()
            if did in old_index
            and did not in new_ids
            and old_index[did].get("severity") != d.get("severity")
        ]
        resolved = [
            old_index[did]
            for did in old_index
            if did in new_index
            and old_index[did].get("severity") in ("CRITICAL", "WARNING")
            and new_index[did].get("severity") == "OK"
        ]
        return {"new": new, "updated": updated, "resolved": resolved}

    def append_history(self, summary: dict) -> None:
        config.HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
        with config.HISTORY_FILE.open("a", encoding="utf-8") as f:
            f.write(json.dumps(summary, default=str) + "\n")
