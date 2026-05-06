# bigin-audit/drive_uploader.py
from __future__ import annotations

import logging
from datetime import datetime
from pathlib import Path

from google.oauth2 import service_account
from googleapiclient.discovery import build
from googleapiclient.http import MediaFileUpload

import config

logger = logging.getLogger(__name__)

_SCOPES = ["https://www.googleapis.com/auth/drive"]


class DriveUploader:
    def __init__(self) -> None:
        creds = service_account.Credentials.from_service_account_file(
            str(config.GOOGLE_SERVICE_ACCOUNT_PATH),
            scopes=_SCOPES,
        )
        self._svc = build("drive", "v3", credentials=creds)

    def upload_files(self, files: list[Path], run_time: datetime) -> list[dict]:
        """Upload files into Vanatvam Audits/YYYY/MM/. Returns list of {name, file_id, link}."""
        folder_id = self._ensure_path([
            config.GOOGLE_DRIVE_FOLDER_ROOT,
            str(run_time.year),
            f"{run_time.month:02d}",
        ])
        results: list[dict] = []
        for path in files:
            file_id = self._upload(path, folder_id)
            self._make_public(file_id)
            link = f"https://drive.google.com/file/d/{file_id}/view?usp=sharing"
            logger.info("Uploaded %s → %s", path.name, link)
            results.append({"name": path.name, "file_id": file_id, "link": link})
        return results

    def _ensure_path(self, parts: list[str]) -> str:
        parent = "root"
        for part in parts:
            parent = self._find_or_create_folder(part, parent)
        return parent

    def _find_or_create_folder(self, name: str, parent_id: str) -> str:
        q = (
            f"name='{name}' and mimeType='application/vnd.google-apps.folder' "
            f"and '{parent_id}' in parents and trashed=false"
        )
        res = self._svc.files().list(q=q, fields="files(id)").execute()
        files = res.get("files", [])
        if files:
            return files[0]["id"]
        meta = {
            "name": name,
            "mimeType": "application/vnd.google-apps.folder",
            "parents": [parent_id],
        }
        folder = self._svc.files().create(body=meta, fields="id").execute()
        return folder["id"]

    def _upload(self, path: Path, parent_id: str) -> str:
        # Remove any existing file with the same name to avoid duplicates
        q = f"name='{path.name}' and '{parent_id}' in parents and trashed=false"
        existing = self._svc.files().list(q=q, fields="files(id)").execute().get("files", [])
        for f in existing:
            self._svc.files().delete(fileId=f["id"]).execute()

        media = MediaFileUpload(str(path), resumable=False)
        meta = {"name": path.name, "parents": [parent_id]}
        result = self._svc.files().create(body=meta, media_body=media, fields="id").execute()
        return result["id"]

    def _make_public(self, file_id: str) -> None:
        self._svc.permissions().create(
            fileId=file_id,
            body={"type": "anyone", "role": "reader"},
        ).execute()
