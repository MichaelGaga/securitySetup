"""Saves clients, scans and settings as plain JSON files in the data folder.

Layout:
  settings.json                       business name, current client, guide progress
  clients/<client>/client.json        email domain, staff emails, fixed marks, checklist
  clients/<client>/scans/<PC>__<date>.json   one file per scan, per PC
  Reports/                            exported PDFs
"""

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from .dates import file_stamp
from .paths import data_dir

DEFAULT_SETTINGS = {"business_name": "Mike's Modding Workshop", "client": "", "guide_done": False}
DEFAULT_CLIENT = {"name": "", "email_domain": "", "emails": [], "fixed": {}, "left_out": [], "checklist": {},
                  "breaches": [], "breaches_checked": ""}


def slug(name: str) -> str:
    s = re.sub(r"[^A-Za-z0-9 _.-]+", "", name).strip()
    return s[:60] or "Unnamed"


def _read(p: Path, default):
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        if isinstance(default, dict) and isinstance(data, dict):
            return {**default, **data}
        return data
    except (OSError, ValueError):
        return json.loads(json.dumps(default))


def _write(p: Path, data) -> None:
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=1, default=str), encoding="utf-8")
    tmp.replace(p)


class Store:
    def __init__(self, root: Optional[Path] = None):
        self.root = Path(root) if root else data_dir()
        self.settings = _read(self.root / "settings.json", DEFAULT_SETTINGS)

    # settings
    def save_settings(self) -> None:
        _write(self.root / "settings.json", self.settings)

    # clients
    def client_dir(self, name: Optional[str] = None) -> Path:
        return self.root / "clients" / slug(name or self.settings.get("client") or "My PC")

    def client(self, name: Optional[str] = None) -> Dict[str, Any]:
        c = _read(self.client_dir(name) / "client.json", DEFAULT_CLIENT)
        c["name"] = c.get("name") or name or self.settings.get("client") or ""
        return c

    def save_client(self, c: Dict[str, Any]) -> None:
        _write(self.client_dir(c["name"]) / "client.json", c)

    def clients(self) -> List[str]:
        base = self.root / "clients"
        if not base.exists():
            return []
        names = []
        for d in sorted(base.iterdir()):
            if d.is_dir():
                names.append(_read(d / "client.json", DEFAULT_CLIENT).get("name") or d.name)
        return names

    # scans
    def save_scan(self, scan: Dict[str, Any]) -> Path:
        when = datetime.fromisoformat(scan["scanned_at"])
        pc = slug(scan.get("computer") or "PC")
        p = self.client_dir() / "scans" / f"{pc}__{file_stamp(when)}.json"
        _write(p, scan)
        return p

    def scans(self, name: Optional[str] = None) -> List[Dict[str, Any]]:
        folder = self.client_dir(name) / "scans"
        out = []
        for p in folder.glob("*.json") if folder.exists() else []:
            s = _read(p, {})
            if isinstance(s, dict) and s.get("scanned_at"):
                s["_file"] = str(p)
                out.append(s)
        return sorted(out, key=lambda s: s["scanned_at"], reverse=True)

    def import_scan(self, path: str) -> bool:
        s = _read(Path(path), {})
        if not isinstance(s, dict) or not s.get("scanned_at") or not isinstance(s.get("facts"), dict):
            return False
        self.save_scan(s)
        return True

    def reports_dir(self) -> Path:
        p = self.root / "Reports"
        p.mkdir(parents=True, exist_ok=True)
        return p
