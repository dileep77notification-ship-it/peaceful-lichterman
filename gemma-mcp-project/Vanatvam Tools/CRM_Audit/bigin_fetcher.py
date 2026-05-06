# bigin_fetcher.py
from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Optional

from composio import ComposioToolSet

import config

logger = logging.getLogger(__name__)

_PER_PAGE = 200


class BiginFetcher:
    def __init__(self) -> None:
        self._toolset = ComposioToolSet(entity_id=config.COMPOSIO_ENTITY_ID)

    def fetch_all(self) -> list[dict]:
        logger.info("Full fetch: all deals from %s", config.ZOHO_MODULE)
        return self._paginate(since=None)

    def fetch_delta(self, since: datetime) -> list[dict]:
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        logger.info("Incremental fetch: changes since %s", since.isoformat())
        return self._paginate(since=since)

    def _paginate(self, since: Optional[datetime]) -> list[dict]:
        all_deals: list[dict] = []
        page = 1
        page_token: Optional[str] = None

        while True:
            params: dict = {
                "module_api_name": config.ZOHO_MODULE,
                "fields": config.ZOHO_FIELDS,
                "page": page,
                "per_page": _PER_PAGE,
                "sort_by": "Modified_Time",
                "sort_order": "desc",
            }
            if page_token:
                params["page_token"] = page_token

            result = self._toolset.execute_action(
                action=config.ZOHO_GET_RECORDS_ACTION,
                params=params,
                entity_id=config.COMPOSIO_ENTITY_ID,
            )

            # Response shape: result["data"]["data"] = list of records
            #                 result["data"]["info"] = pagination metadata
            payload = result.get("data") or {}
            if isinstance(payload, dict):
                records: list[dict] = payload.get("data") or []
                info: dict = payload.get("info") or {}
            else:
                records = []
                info = {}

            # Guard: skip any non-dict entries returned by the API
            records = [r for r in records if isinstance(r, dict)]

            if not records:
                break

            if since is not None:
                page_matches = [r for r in records if _modified_after(r, since)]
                all_deals.extend(page_matches)
                logger.info(
                    "Page %d: %d records, %d after cutoff (total: %d)",
                    page, len(records), len(page_matches), len(all_deals),
                )
                # Records are sorted desc by Modified_Time; once we see older ones, stop
                if len(page_matches) < len(records):
                    break
            else:
                all_deals.extend(records)
                logger.info(
                    "Page %d: %d records (total: %d)", page, len(records), len(all_deals)
                )

            if not info.get("more_records", False):
                break

            page_token = info.get("next_page_token")
            page += 1

        return all_deals

    def fetch_contact_project_map(self) -> dict[str, str]:
        """Return {contact_id: project_name} for all contacts that have a Project set."""
        project_map: dict[str, str] = {}
        page = 1
        while True:
            result = self._toolset.execute_action(
                action=config.ZOHO_GET_RECORDS_ACTION,
                params={
                    "module_api_name": "Contacts",
                    "fields": "id,Project",
                    "page": page,
                    "per_page": 200,
                },
                entity_id=config.COMPOSIO_ENTITY_ID,
            )
            payload = result.get("data") or {}
            records: list[dict] = payload.get("data") or []
            info: dict = payload.get("info") or {}
            for c in records:
                proj = c.get("Project") or ""
                # Filter out raw Zoho IDs (long numeric strings) that aren't resolved names
                if proj and not (proj.isdigit() and len(proj) > 10):
                    project_map[c["id"]] = proj
            if not info.get("more_records", False):
                break
            page += 1
        logger.info("Contact project map: %d entries across %d pages", len(project_map), page)
        return project_map


def _modified_after(record: dict, since: datetime) -> bool:
    raw = record.get("Modified_Time") or record.get("modified_time")
    if not raw:
        return True
    try:
        dt = datetime.fromisoformat(str(raw))
        if not dt.tzinfo:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt > since
    except (ValueError, TypeError):
        return True
