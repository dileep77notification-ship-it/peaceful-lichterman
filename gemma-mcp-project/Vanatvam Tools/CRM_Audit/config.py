# bigin-audit/config.py
from __future__ import annotations

import os
from pathlib import Path

from dotenv import load_dotenv

load_dotenv()

BASE_DIR = Path(__file__).parent
AUDIT_STATE_DIR = BASE_DIR / "audit_state"
REPORTS_DIR = BASE_DIR / "reports"
LAST_RUN_FILE = AUDIT_STATE_DIR / "last_run.json"
SNAPSHOT_FILE = AUDIT_STATE_DIR / "current_snapshot.json"
HISTORY_FILE = REPORTS_DIR / "history.jsonl"
DASHBOARD_LATEST = REPORTS_DIR / "dashboard_latest.html"

GOOGLE_SERVICE_ACCOUNT_PATH = Path(
    os.getenv("GOOGLE_SERVICE_ACCOUNT_PATH", "service_account.json")
)
GOOGLE_DRIVE_FOLDER_ROOT: str = os.getenv("GOOGLE_DRIVE_FOLDER_ROOT", "Vanatvam Audits")

# LM Studio (local Gemma) — OpenAI-compatible endpoint
LM_STUDIO_BASE_URL: str = os.getenv("LM_STUDIO_BASE_URL", "http://localhost:1234/v1")
LM_STUDIO_MODEL: str = os.getenv("LM_STUDIO_MODEL", "gemma-4-e4b")  # match name shown in LM Studio
LM_STUDIO_API_KEY: str = os.getenv("LM_STUDIO_API_KEY", "lm-studio")  # set this if auth is enabled in LM Studio

COMPOSIO_ENTITY_ID = "pg-test-jZ2QMuqfQrOLMUtiD18vqz5lI7X5uJzo"
ZOHO_MODULE = "Pipelines"

ZOHO_GET_RECORDS_ACTION = "ZOHO_BIGIN_GET_RECORDS"

# Fields to retrieve from Zoho Bigin — adjust to match actual field API names in your org
# [uncertain: exact field names in your Zoho Bigin Pipelines module]
ZOHO_FIELDS = (
    "id,Deal_Name,Stage,Owner,Account_Name,Amount,"
    "Modified_Time,Created_Time,Last_Activity_Time,"
    "Category,Lead_Category,Description,Contact_Name"
)

SLA_RULES: list[dict] = [
    {
        "name": "New lead breach",
        "stage_category": "NEW_LEAD",
        "min_hours": 4,
        "max_hours": None,
        "severity": "CRITICAL",
    },
    {
        "name": "Hot pre-visit stall",
        "stage_category": "HOT_PRE_VISIT",
        "min_hours": 72,
        "max_hours": None,
        "severity": "CRITICAL",
    },
    {
        "name": "Post-visit window",
        "stage_category": "POST_VISIT",
        "min_hours": 48,
        "max_hours": 72,
        "severity": "WARNING",
    },
    {
        "name": "Post-visit ghost",
        "stage_category": "POST_VISIT",
        "min_hours": 72,
        "max_hours": None,
        "severity": "CRITICAL",
    },
    {
        "name": "Warm stall warning",
        "stage_category": "WARM",
        "min_hours": 120,
        "max_hours": 240,
        "severity": "WARNING",
    },
    {
        "name": "Warm stall critical",
        "stage_category": "WARM",
        "min_hours": 336,
        "max_hours": None,
        "severity": "CRITICAL",
    },
    {
        "name": "Not answering breach",
        "stage_category": "NOT_ANSWERING",
        "min_hours": 240,
        "max_hours": None,
        "severity": "CRITICAL",
    },
    {
        "name": "Advanced nurturing stall",
        "stage_category": "ADVANCED_NURTURING",
        "min_hours": 168,
        "max_hours": None,
        "severity": "WARNING",
    },
]

# [uncertain: exact stage names in Zoho Bigin "Pipelines" module — adjust to match your CRM config]
STAGE_CATEGORY_MAP: dict[str, str] = {
    "New": "NEW_LEAD",
    "New Lead": "NEW_LEAD",
    "Hot": "HOT_PRE_VISIT",
    "Hot - Pre Visit": "HOT_PRE_VISIT",
    "Hot Pre-Visit": "HOT_PRE_VISIT",
    "Post Visit": "POST_VISIT",
    "Post-Visit": "POST_VISIT",
    "Warm": "WARM",
    "Warm Lead": "WARM",
    "Not Answering": "NOT_ANSWERING",
    "Advanced Nurturing": "ADVANCED_NURTURING",
    "Nurturing": "ADVANCED_NURTURING",
    "Won": "WON",
    "Lost": "DEAD_PIPELINE",
    "Dead": "DEAD_PIPELINE",
    "Closed Won": "WON",
    "Closed Lost": "DEAD_PIPELINE",
    "Junk": "DEAD_PIPELINE",
}

SEVERITY_ORDER: dict[str, int] = {
    "CRITICAL": 0,
    "WARNING": 1,
    "DEAD_PIPELINE": 2,
    "OK": 3,
}

LM_STUDIO_BATCH_SIZE = 4  # keep low — local GPU saturates faster than cloud API

DEAL_NAME_PROJECT_MAP: dict[str, str] = {
    "AV": "Anantavana",
    "MV": "Madhuvana",
    "SV": "Saptavana",
    "SVM": "Shukhavana",
    "VK": "Vismaya",
}
