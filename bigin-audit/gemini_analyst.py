# bigin-audit/gemini_analyst.py
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

import google.generativeai as genai

import config

logger = logging.getLogger(__name__)

_PLAYBOOK = """
Vanatvam is a luxury vacation rental and real-estate investment company in India.
Products: Managed villa plots, holiday homes, luxury fractional ownership in tourist destinations.
Customers: HNI investors, vacation-home seekers, early retirees.
Sales cycle: New Lead → Site visit scheduling (Hot stage) → Post-visit follow-up → Booking/Win.
Typical cycle: 2–8 weeks. Site visits are the primary conversion gate.
SLA philosophy: Speed is the primary competitive advantage. Every delayed follow-up risks losing
the prospect to a competitor. Owners are personally accountable for SLA adherence.
"""

_PROMPT = """\
You are a CRM audit analyst for Vanatvam, a luxury vacation-rental investment company.

Company Context:
{playbook}

Analyze this SLA breach and write a concise 2–3 sentence narrative covering:
1. The nature and severity of the breach.
2. The business risk this represents for Vanatvam.
3. The immediate action required from the owner.

Deal:
- Name: {name}
- Stage: {stage}
- Owner: {owner}
- Project: {project}
- Last Activity: {last_activity}
- Elapsed: {elapsed_hours:.1f} hrs ({elapsed_days:.1f} days)
- Breach Rule: {breach_rule}
- Severity: {severity}

Write in present tense, professional tone. Be specific about the elapsed time.
"""


def generate_narratives(
    deals: list[dict],
    max_workers: int = config.GEMINI_BATCH_SIZE,
) -> list[dict]:
    """Generate Gemini narratives for breach deals. Skips gracefully if no API key."""
    if not config.GEMINI_API_KEY:
        logger.warning("GEMINI_API_KEY not set — skipping narrative generation")
        return deals

    genai.configure(api_key=config.GEMINI_API_KEY)
    model = genai.GenerativeModel("gemini-2.0-flash")

    breach_deals = [d for d in deals if d.get("severity") in ("CRITICAL", "WARNING")]
    logger.info(
        "Generating narratives for %d breach deals (workers=%d)",
        len(breach_deals), max_workers,
    )

    deal_index = {d["id"]: d for d in deals}

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_to_id = {
            pool.submit(_generate_one, model, d): d["id"]
            for d in breach_deals
        }
        for future in as_completed(future_to_id):
            deal_id = future_to_id[future]
            try:
                deal_index[deal_id]["narrative"] = future.result(timeout=30)
            except Exception as exc:
                logger.error("Narrative failed for deal %s: %s", deal_id, exc)
                deal_index[deal_id]["narrative"] = None

    return list(deal_index.values())


def _generate_one(model, deal: dict) -> str:
    elapsed_hours: float = deal.get("elapsed_hours") or 0.0
    prompt = _PROMPT.format(
        playbook=_PLAYBOOK,
        name=deal.get("name", ""),
        stage=deal.get("stage", ""),
        owner=deal.get("owner", ""),
        project=deal.get("project", ""),
        last_activity=deal.get("last_activity", ""),
        elapsed_hours=elapsed_hours,
        elapsed_days=elapsed_hours / 24,
        breach_rule=deal.get("breach_rule", ""),
        severity=deal.get("severity", ""),
    )
    response = model.generate_content(prompt)
    return response.text.strip()
