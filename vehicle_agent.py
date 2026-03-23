from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests

from config import HTTP_TIMEOUT, ISSUER_URL, RSU_URL
from state_store import JsonLogger, JsonStore, now_iso
from tpm_utils import TPMManager


@dataclass
class VehicleAgent:
    vehicle_id: str

    def __post_init__(self) -> None:
        self.store = JsonStore()
        self.logger = JsonLogger()
        self.tpm = TPMManager(self.vehicle_id)
        self.base = Path(self.store.path("vehicle", self.vehicle_id, "state.json")).parent
        self.base.mkdir(parents=True, exist_ok=True)

    @property
    def state_path_parts(self) -> tuple[str, ...]:
        return ("vehicle", self.vehicle_id, "state.json")

    def load_state(self) -> dict[str, Any]:
        return self.store.load(*self.state_path_parts, default={}) or {}

    def save_state(self, state: dict[str, Any]) -> None:
        self.store.save(state, *self.state_path_parts)

    def ensure_identity(self) -> str:
        pub_pem = self.tpm.public_pem()
        state = self.load_state()
        state["vehicle_id"] = self.vehicle_id
        state["tpm_pub_pem"] = pub_pem
        state["tpm_mode"] = self.tpm.describe_mode()
        state.setdefault("created_at", now_iso())
        self.save_state(state)
        return pub_pem

    def issuer_post(self, path: str, payload: dict[str, Any]) -> requests.Response:
        return requests.post(f"{ISSUER_URL}{path}", json=payload, timeout=HTTP_TIMEOUT)

    def rsu_get(self, path: str) -> requests.Response:
        return requests.get(f"{RSU_URL}{path}", timeout=HTTP_TIMEOUT)

    def rsu_post(self, path: str, payload: dict[str, Any]) -> requests.Response:
        return requests.post(f"{RSU_URL}{path}", json=payload, timeout=HTTP_TIMEOUT)
