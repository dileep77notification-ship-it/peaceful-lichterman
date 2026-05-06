# gemini_analyst.py — uses local Gemma via LM Studio (OpenAI-compatible API)
from __future__ import annotations

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed

from openai import OpenAI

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


def _make_client() -> OpenAI:
    return OpenAI(
        base_url=config.LM_STUDIO_BASE_URL,
        api_key=config.LM_STUDIO_API_KEY,
    )


def generate_narratives(
    deals: list[dict],
    max_workers: int = config.LM_STUDIO_BATCH_SIZE,
) -> list[dict]:
    """Generate local Gemma narratives for breach deals via LM Studio."""
    breach_deals = [d for d in deals if d.get("severity") in ("CRITICAL", "WARNING")]
    if not breach_deals:
        return deals

    logger.info(
        "Generating narratives for %d breach deals via LM Studio (%s, workers=%d)",
        len(breach_deals), config.LM_STUDIO_MODEL, max_workers,
    )

    deal_index = {d["id"]: d for d in deals}

    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        future_to_id = {
            pool.submit(_generate_one, d): d["id"]
            for d in breach_deals
        }
        for future in as_completed(future_to_id):
            deal_id = future_to_id[future]
            try:
                deal_index[deal_id]["narrative"] = future.result(timeout=120)
            except Exception as exc:
                logger.error("Narrative failed for deal %s: %s", deal_id, exc)
                deal_index[deal_id]["narrative"] = None

    return list(deal_index.values())


def _generate_one(deal: dict) -> str:
    client = _make_client()
    elapsed_hours: float = deal.get("elapsed_hours") or 0.0
    prompt = _PROMPT.format(
        playbook=_PLAYBOOK,
        name=deal.get("name") or "",
        stage=deal.get("stage") or "",
        owner=deal.get("owner") or "",
        project=deal.get("project") or "",
        last_activity=deal.get("last_activity") or "",
        elapsed_hours=elapsed_hours,
        elapsed_days=elapsed_hours / 24,
        breach_rule=deal.get("breach_rule") or "",
        severity=deal.get("severity") or "",
    )
    response = client.chat.completions.create(
        model=config.LM_STUDIO_MODEL,
        messages=[{"role": "user", "content": prompt}],
        temperature=0.3,
        max_tokens=400,
    )
    return response.choices[0].message.content.strip()
