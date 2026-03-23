from __future__ import annotations

import time
from typing import Any

import requests

from config import HTTP_TIMEOUT, TA_URL
from strong_auth_protocol import execute_strong_auth
from vehicle_agent import VehicleAgent


def execute_trace_and_revoke(agent: VehicleAgent, event_id: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    resp = requests.post(f"{TA_URL}/trace-and-revoke", json={"event_id": event_id}, timeout=HTTP_TIMEOUT)
    if resp.status_code >= 400:
        try:
            body = resp.json()
        except ValueError:
            body = {"reason": resp.text or "http-error"}
        return {
            "trace_ok": False,
            "trace_member_id": body.get("member_id"),
            "trace_reference": body.get("trace_reference"),
            "revocation_tag": body.get("revocation_tag"),
            "retry_ok": False,
            "retry_reason": body.get("reason", "http-error"),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
        }
    body = resp.json()

    try:
        retry = execute_strong_auth(agent)
    except requests.HTTPError as exc:
        retry_body: dict[str, Any] = {}
        if exc.response is not None:
            try:
                retry_body = exc.response.json()
            except ValueError:
                retry_body = {"reason": exc.response.text or "http-error"}
        retry = {
            "ok": False,
            "reason": retry_body.get("reason", "http-error"),
        }

    result = {
        "trace_ok": body.get("ok", False),
        "trace_member_id": body.get("member_id"),
        "trace_reference": body.get("trace_reference"),
        "revocation_tag": body.get("revocation_tag"),
        "retry_ok": retry.get("ok", False),
        "retry_reason": retry.get("reason"),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
    }
    return result
