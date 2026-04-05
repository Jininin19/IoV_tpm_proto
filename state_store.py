from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from config import DATA_DIR, LOG_DIR


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


class JsonStore:
    _lock = threading.RLock()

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
        last_error: Exception | None = None
        for attempt in range(3):
            try:
                with self._lock:
                    return json.loads(p.read_text(encoding="utf-8"))
            except json.JSONDecodeError as exc:
                last_error = exc
                if attempt == 2:
                    break
                time.sleep(0.02)
        if last_error is not None:
            raise last_error
        return default

    def save(self, obj: Any, *parts: str) -> Path:
        p = self.path(*parts)
        payload = json.dumps(obj, ensure_ascii=False, indent=2)
        with self._lock:
            with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(p.parent), delete=False) as handle:
                handle.write(payload)
                temp_name = handle.name
            last_error: Exception | None = None
            for attempt in range(6):
                try:
                    os.replace(temp_name, p)
                    last_error = None
                    break
                except PermissionError as exc:
                    last_error = exc
                    if attempt == 5:
                        break
                    time.sleep(0.03 * (attempt + 1))
            if last_error is not None:
                raise last_error
        return p


class JsonLogger:
    _lock = threading.RLock()

    def __init__(self, base_dir: Path | None = None):
        self.base_dir = Path(base_dir or LOG_DIR)
        self.base_dir.mkdir(parents=True, exist_ok=True)

    def append(self, record: dict[str, Any], *parts: str) -> Path:
        p = self.base_dir.joinpath(*parts)
        p.parent.mkdir(parents=True, exist_ok=True)
        with self._lock:
            with p.open("a", encoding="utf-8") as f:
                f.write(json.dumps(record, ensure_ascii=False) + "\n")
        return p
