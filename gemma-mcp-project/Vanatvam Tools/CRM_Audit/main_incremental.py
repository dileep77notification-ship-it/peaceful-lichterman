#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# bigin-audit/main_incremental.py
from __future__ import annotations

import argparse
import logging
import sys
from datetime import datetime, timezone

import config
from state_manager import StateManager
from bigin_fetcher import BiginFetcher
from stage_mapper import normalize_deal
from rules_engine import evaluate_deal
from report_generator import generate_markdown_report
from generate_dashboard import generate_dashboard

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)-8s %(name)s — %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
    stream=sys.stdout,
)
logger = logging.getLogger("main")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Zoho Bigin incremental CRM audit")
    p.add_argument("--full", action="store_true", help="Force full fetch (ignore last run)")
    p.add_argument("--gemma", action="store_true", help="Enable local Gemma narrative generation via LM Studio")
    p.add_argument(
        "--workers", type=int, default=config.LM_STUDIO_BATCH_SIZE,
        help="Parallel workers for Gemini (default: %(default)s)",
    )
    p.add_argument("--reset", action="store_true", help="Clear all state before running")
    return p.parse_args()


def main() -> None:
    args = parse_args()
    run_time = datetime.now(timezone.utc)

    config.AUDIT_STATE_DIR.mkdir(parents=True, exist_ok=True)
    config.REPORTS_DIR.mkdir(parents=True, exist_ok=True)

    state = StateManager()

    if args.reset:
        config.LAST_RUN_FILE.unlink(missing_ok=True)
        config.SNAPSHOT_FILE.unlink(missing_ok=True)
        logger.info("State reset complete")

    last_run = state.load_last_run()
    is_incremental = last_run is not None and not args.full

    # --- Fetch ---
    fetcher = BiginFetcher()
    contact_project_map = fetcher.fetch_contact_project_map()

    if is_incremental:
        logger.info("Incremental fetch — delta since %s", last_run.isoformat())
        raw_delta = fetcher.fetch_delta(since=last_run)
    else:
        logger.info("Full fetch")
        raw_delta = fetcher.fetch_all()

    # --- Normalize + evaluate the fetched batch ---
    delta = [evaluate_deal(normalize_deal(r, contact_project_map)) for r in raw_delta]
    logger.info("Processed %d deals from fetch", len(delta))

    # --- Merge with existing snapshot ---
    old_snapshot = state.load_snapshot()
    merged = state.merge_snapshot(old_snapshot, delta)

    # Re-evaluate every deal so elapsed_hours is current for carried-over deals
    all_deals = [evaluate_deal(d) for d in merged]

    # --- Change detection ---
    changes = state.detect_changes(old_snapshot, all_deals)
    logger.info(
        "Changes — new:%d updated:%d resolved:%d",
        len(changes["new"]), len(changes["updated"]), len(changes["resolved"]),
    )

    # --- AI narratives (only new/changed breaches) ---
    if args.gemma:
        from gemini_analyst import generate_narratives
        narrative_targets = changes["new"] + changes["updated"]
        if narrative_targets:
            logger.info("Generating Gemini narratives for %d deals", len(narrative_targets))
            enriched = generate_narratives(narrative_targets, max_workers=args.workers)
            narrative_index = {d["id"]: d for d in enriched}
            all_deals = [narrative_index.get(d["id"], d) for d in all_deals]

    # --- Persist state ---
    state.save_snapshot(all_deals)
    state.save_last_run(run_time)

    ts = run_time.strftime("%Y-%m-%d_%H-%M-%S")

    # --- Markdown report ---
    md_content = generate_markdown_report(all_deals, changes, run_time)
    md_path = config.REPORTS_DIR / f"{ts}_report.md"
    md_path.write_text(md_content, encoding="utf-8")
    logger.info("Markdown: %s", md_path.name)

    # --- HTML dashboard ---
    html_content = generate_dashboard(all_deals, run_time)
    config.DASHBOARD_LATEST.write_text(html_content, encoding="utf-8")
    html_backup = config.REPORTS_DIR / f"{ts}_dashboard.html"
    html_backup.write_text(html_content, encoding="utf-8")
    logger.info("Dashboard: %s (+ %s)", config.DASHBOARD_LATEST.name, html_backup.name)

    # --- History entry ---
    summary = {
        "timestamp": run_time.isoformat(),
        "mode": "incremental" if is_incremental else "full",
        "total_deals": len(all_deals),
        "critical": sum(1 for d in all_deals if d.get("severity") == "CRITICAL"),
        "warning": sum(1 for d in all_deals if d.get("severity") == "WARNING"),
        "ok": sum(1 for d in all_deals if d.get("severity") == "OK"),
        "dead_pipeline": sum(1 for d in all_deals if d.get("severity") == "DEAD_PIPELINE"),
        "new_deals": len(changes["new"]),
        "updated": len(changes["updated"]),
        "resolved": len(changes["resolved"]),
    }
    state.append_history(summary)

    # --- Google Drive upload ---
    try:
        from drive_uploader import DriveUploader
        links = DriveUploader().upload_files([html_backup, md_path], run_time)
        for info in links:
            logger.info("Drive: %s → %s", info["name"], info["link"])
    except Exception as exc:
        logger.error("Drive upload failed (non-fatal): %s", exc)

    logger.info(
        "Audit complete — total:%d  critical:%d  warning:%d  ok:%d  dead:%d",
        summary["total_deals"], summary["critical"], summary["warning"],
        summary["ok"], summary["dead_pipeline"],
    )


if __name__ == "__main__":
    main()
