# bigin-audit/bigin_fetcher.py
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
        """Fetch every deal from the Pipelines module."""
        logger.info("Full fetch: all deals from %s", config.ZOHO_MODULE)
        return self._paginate(since=None)

    def fetch_delta(self, since: datetime) -> list[dict]:
        """Fetch only deals with Modified_Time > since.

        Strategy: sort by Modified_Time descending, stop pagination once the first
        record on a page is older than `since`. This avoids needing criteria support.
        """
        if since.tzinfo is None:
            since = since.replace(tzinfo=timezone.utc)
        logger.info("Incremental fetch: changes since %s", since.isoformat())
        return self._paginate(since=since)

    def _paginate(self, since: Optional[datetime]) -> list[dict]:
        all_deals: list[dict] = []
        page = 1

        while True:
            params: dict = {
                "module_api_name": config.ZOHO_MODULE,
                "fields": config.ZOHO_FIELDS,
                "page": page,
                "per_page": _PER_PAGE,
                "sort_by": "Modified_Time",
                "sort_order": "desc",
            }

            result = self._toolset.execute_action(
                action=config.ZOHO_GET_RECORDS_ACTION,
                params=params,
                entity_id=config.COMPOSIO_ENTITY_ID,
            )

            # Composio may wrap the response differently — handle both shapes
            records: list[dict] = (
                result.get("data", [])
                or result.get("records", [])
                or []
            )
            if not records:
                break

            if since is not None:
                # Filter to only records modified after `since`; stop when page has none
                page_matches = [r for r in records if _modified_after(r, since)]
                all_deals.extend(page_matches)
                logger.info(
                    "Page %d: %d records, %d matched since filter (total: %d)",
                    page, len(records), len(page_matches), len(all_deals),
                )
                # If this page had fewer matches than total records, we've passed the cutoff
                if len(page_matches) < len(records):
                    break
            else:
                all_deals.extend(records)
                logger.info(
                    "Page %d: %d records (total: %d)", page, len(records), len(all_deals)
                )

            if len(records) < _PER_PAGE:
                break
            page += 1

        return all_deals


def _modified_after(record: dict, since: datetime) -> bool:
    raw = record.get("Modified_Time") or record.get("modified_time") or record.get("modifiedTime")
    if not raw:
        return True  # include records with missing timestamps on the safe side
    try:
        dt = datetime.fromisoformat(str(raw))
        if not dt.tzinfo:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt > since
    except (ValueError, TypeError):
        return True
