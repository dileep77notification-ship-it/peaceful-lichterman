# bigin-audit/report_generator.py
from __future__ import annotations

from datetime import datetime


def generate_markdown_report(
    deals: list[dict],
    changes: dict,
    run_time: datetime,
) -> str:
    ts = run_time.strftime("%Y-%m-%d %H:%M UTC")
    total = len(deals)
    critical = [d for d in deals if d.get("severity") == "CRITICAL"]
    warning = [d for d in deals if d.get("severity") == "WARNING"]
    ok = [d for d in deals if d.get("severity") == "OK"]
    dead = [d for d in deals if d.get("severity") == "DEAD_PIPELINE"]

    lines: list[str] = [
        f"# Vanatvam CRM Audit — {ts}",
        "",
        "## Summary",
        "",
        "| Metric | Count |",
        "|--------|-------|",
        f"| Total Deals | {total} |",
        f"| CRITICAL | {len(critical)} |",
        f"| WARNING | {len(warning)} |",
        f"| OK | {len(ok)} |",
        f"| DEAD_PIPELINE | {len(dead)} |",
        f"| New this run | {len(changes.get('new', []))} |",
        f"| Updated (severity changed) | {len(changes.get('updated', []))} |",
        f"| Resolved | {len(changes.get('resolved', []))} |",
        "",
    ]

    if changes.get("new"):
        lines += ["## New Deals This Run", ""]
        for d in changes["new"]:
            lines.append(
                f"- **{d.get('name', 'Unnamed')}** ({d.get('severity', 'OK')}) — "
                f"{d.get('owner', '')} / {d.get('project', '')}"
            )
        lines.append("")

    if changes.get("resolved"):
        lines += ["## Resolved Since Last Run", ""]
        for d in changes["resolved"]:
            lines.append(f"- {d.get('name', 'Unnamed')} — {d.get('owner', '')}")
        lines.append("")

    for sev, bucket in [("CRITICAL", critical), ("WARNING", warning)]:
        if not bucket:
            continue
        lines += [f"## {sev} Breaches ({len(bucket)})", ""]
        lines += [
            "| Deal | Owner | Project | Stage | Elapsed (hrs) | Breach Rule |",
            "|------|-------|---------|-------|---------------|-------------|",
        ]
        sorted_bucket = sorted(
            bucket, key=lambda d: d.get("elapsed_hours") or 0, reverse=True
        )
        for d in sorted_bucket:
            hrs = d.get("elapsed_hours")
            elapsed_str = f"{hrs:.1f}" if hrs is not None else "—"
            lines.append(
                f"| {d.get('name', '')} | {d.get('owner', '')} | {d.get('project', '')} "
                f"| {d.get('stage', '')} | {elapsed_str} | {d.get('breach_rule', '')} |"
            )
        lines.append("")

        narrative_deals = [d for d in sorted_bucket if d.get("narrative")]
        if narrative_deals:
            lines += ["### AI Narratives", ""]
            for d in narrative_deals:
                lines += [f"**{d.get('name', '')}**", "", d["narrative"], ""]

    return "\n".join(lines)
