from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

import requests

from config import HTTP_TIMEOUT, TA_URL
from fast_auth_protocol import prepare_fast_auth_request, submit_fast_auth_request
from register_protocol import execute_register
from strong_auth_protocol import prepare_strong_auth_request, submit_strong_auth_request
from trace_revoke_protocol import execute_trace_and_revoke
from vehicle_agent import VehicleAgent


@dataclass
class RemoteVehicleAgent:
    vehicle_id: str
    worker_url: str
    timeout: float = HTTP_TIMEOUT
    session: requests.Session = field(default_factory=requests.Session)

    def __post_init__(self) -> None:
        self.worker_url = self.worker_url.rstrip("/")

    def _get(self, path: str) -> dict[str, Any]:
        resp = self.session.get(f"{self.worker_url}{path}", timeout=self.timeout)
        if resp.status_code >= 400:
            try:
                body = resp.json()
            except ValueError:
                body = {"reason": resp.text or f"http-{resp.status_code}"}
            raise RuntimeError(f"worker-get-error[{path}]: {body.get('stage', '')} {body.get('reason', f'http-{resp.status_code}')}")
        return resp.json()

    def _post(self, path: str, payload: dict[str, Any]) -> dict[str, Any]:
        resp = self.session.post(f"{self.worker_url}{path}", json=payload, timeout=self.timeout)
        if resp.status_code >= 400:
            try:
                body = resp.json()
            except ValueError:
                body = {"reason": resp.text or f"http-{resp.status_code}"}
            raise RuntimeError(f"worker-post-error[{path}]: {body.get('stage', '')} {body.get('reason', f'http-{resp.status_code}')}")
        return resp.json()

    def load_state(self) -> dict[str, Any]:
        return self._get(f"/api/vehicle/state/{self.vehicle_id}").get("state", {})

    def ensure_registered(self) -> dict[str, Any]:
        return self._post("/api/vehicle/register", {"vehicle_id": self.vehicle_id}).get("result", {})

    def ensure_strong_ready(self) -> dict[str, Any]:
        return self._post("/api/vehicle/strong-auth", {"vehicle_id": self.vehicle_id, "log_result": False}).get("result", {})

    def ensure_fast_ready(self) -> dict[str, Any]:
        state = self.load_state()
        token = state.get("token")
        if token:
            try:
                import time

                if int(token["payload"]["expires_at"]) >= int(time.time()):
                    return {"ok": True, "cached": True, "reason": "ok"}
            except Exception:
                pass
        return self.ensure_strong_ready()

    def prepare_strong(self) -> tuple[dict[str, Any], dict[str, Any]]:
        body = self._post("/api/vehicle/prepare-strong", {"vehicle_id": self.vehicle_id})
        return body["request_core"], body["context"]

    def submit_strong(self, request_core: dict[str, Any], *, context: dict[str, Any] | None = None, log_result: bool = False) -> dict[str, Any]:
        payload: dict[str, Any] = {"vehicle_id": self.vehicle_id, "request_core": request_core, "log_result": log_result}
        if context is not None:
            payload["context"] = context
        return self._post("/api/vehicle/submit-strong", payload).get("result", {})

    def prepare_fast(self) -> tuple[dict[str, Any], dict[str, Any]]:
        body = self._post("/api/vehicle/prepare-fast", {"vehicle_id": self.vehicle_id})
        return body["request_payload"], body["context"]

    def submit_fast(self, request_payload: dict[str, Any], *, log_result: bool = False) -> dict[str, Any]:
        return self._post(
            "/api/vehicle/submit-fast",
            {"vehicle_id": self.vehicle_id, "request_payload": request_payload, "log_result": log_result},
        ).get("result", {})

    def trace_and_revoke(self, event_id: str) -> dict[str, Any]:
        return self._post("/api/vehicle/trace-revoke", {"vehicle_id": self.vehicle_id, "event_id": event_id}).get("result", {})


def build_agent(vehicle_id: str, worker_url: str | None = None) -> VehicleAgent | RemoteVehicleAgent:
    if worker_url:
        return RemoteVehicleAgent(vehicle_id=vehicle_id, worker_url=worker_url)
    return VehicleAgent(vehicle_id)


def ensure_registered(agent: VehicleAgent | RemoteVehicleAgent) -> dict[str, Any]:
    if isinstance(agent, RemoteVehicleAgent):
        return agent.ensure_registered()
    state = agent.load_state()
    if state.get("credential") and state.get("member_id"):
        return {
            "ok": True,
            "vehicle_id": agent.vehicle_id,
            "member_id": state.get("member_id"),
            "trace_reference": state.get("trace_reference"),
            "cached": True,
        }
    return execute_register(agent)


def ensure_strong_ready(agent: VehicleAgent | RemoteVehicleAgent) -> dict[str, Any]:
    if isinstance(agent, RemoteVehicleAgent):
        return agent.ensure_strong_ready()
    ensure_registered(agent)
    request_core, context = prepare_strong_auth_request(agent)
    return submit_strong_auth_request(agent, request_core, context=context)


def ensure_fast_ready(agent: VehicleAgent | RemoteVehicleAgent) -> dict[str, Any]:
    if isinstance(agent, RemoteVehicleAgent):
        return agent.ensure_fast_ready()
    state = agent.load_state()
    token = state.get("token")
    import time

    now_ts = int(time.time())
    if token and int(token["payload"]["expires_at"]) >= now_ts:
        return {"ok": True, "cached": True, "reason": "ok"}
    return ensure_strong_ready(agent)


def capture_strong_request(agent: VehicleAgent | RemoteVehicleAgent) -> tuple[dict[str, Any], dict[str, Any]]:
    if isinstance(agent, RemoteVehicleAgent):
        return agent.prepare_strong()
    ensure_registered(agent)
    return prepare_strong_auth_request(agent)


def capture_fast_request(agent: VehicleAgent | RemoteVehicleAgent) -> tuple[dict[str, Any], dict[str, Any]]:
    if isinstance(agent, RemoteVehicleAgent):
        return agent.prepare_fast()
    ensure_fast_ready(agent)
    return prepare_fast_auth_request(agent)


def send_strong_request(
    agent: VehicleAgent | RemoteVehicleAgent,
    request_payload: dict[str, Any],
    *,
    context: dict[str, Any] | None = None,
    log_result: bool = False,
) -> dict[str, Any]:
    if isinstance(agent, RemoteVehicleAgent):
        return agent.submit_strong(request_payload, context=context, log_result=log_result)
    return submit_strong_auth_request(agent, request_payload, context=context, log_result=log_result)


def send_fast_request(
    agent: VehicleAgent | RemoteVehicleAgent,
    request_payload: dict[str, Any],
    *,
    log_result: bool = False,
) -> dict[str, Any]:
    if isinstance(agent, RemoteVehicleAgent):
        return agent.submit_fast(request_payload, log_result=log_result)
    return submit_fast_auth_request(agent, request_payload, log_result=log_result)


def trace_and_revoke(agent: VehicleAgent | RemoteVehicleAgent, event_id: str) -> dict[str, Any]:
    if isinstance(agent, RemoteVehicleAgent):
        return agent.trace_and_revoke(event_id)
    return execute_trace_and_revoke(agent, event_id)


def probe_services() -> dict[str, Any]:
    services: dict[str, Any] = {"issuer": False, "rsu": False, "ta": False}
    try:
        from config import ISSUER_URL, RSU_URL

        issuer_resp = requests.get(f"{ISSUER_URL}/member/resolve/__health__", timeout=HTTP_TIMEOUT)
        services["issuer"] = issuer_resp.status_code in {404, 200}
        rsu_resp = requests.get(f"{RSU_URL}/context", timeout=HTTP_TIMEOUT)
        services["rsu"] = rsu_resp.status_code == 200
        ta_resp = requests.post(f"{TA_URL}/trace-and-revoke", json={}, timeout=HTTP_TIMEOUT)
        services["ta"] = ta_resp.status_code == 400
    except requests.RequestException:
        pass
    return services
