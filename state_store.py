from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import DATA_DIR, LOG_DIR


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class JsonStore:
    def __init__(self, base_dir: Path | None = None):
        self.base_dir = Path(base_dir or DATA_DIR)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def path(self, *parts: str) -> Path:
        p = self.base_dir.joinpath(*parts)
        p.parent.mkdir(parents=True, exist_ok=True)
        return p

    def load(self, *parts: str, default: Any = None) -> Any:
        p = self.path(*parts)
        if not p.exists():
            return default
        return json.loads(p.read_text(encoding="utf-8"))

    def save(self, obj: Any, *parts: str) -> Path:
        p = self.path(*parts)
        p.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
        return p


class JsonLogger:
    def __init__(self, base_dir: Path | None = None):
        self.base_dir = Path(base_dir or LOG_DIR)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def append(self, record: dict[str, Any], *parts: str) -> Path:
        p = self.base_dir.joinpath(*parts)
        p.parent.mkdir(parents=True, exist_ok=True)
        with p.open("a", encoding="utf-8") as f:
            f.write(json.dumps(record, ensure_ascii=False) + "\n")
        return p
