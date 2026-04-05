from __future__ import annotations

import time
from typing import Any

import requests

from config import HTTP_TIMEOUT, TA_URL
from strong_auth_protocol import execute_strong_auth
from vehicle_agent import VehicleAgent


def request_trace_and_revoke(event_id: str) -> dict[str, Any]:
    t0 = time.perf_counter()
    resp = requests.post(f"{TA_URL}/trace-and-revoke", json={"event_id": event_id}, timeout=HTTP_TIMEOUT)
    if resp.status_code >= 400:
        try:
            body = resp.json()
        except ValueError:
            body = {"reason": resp.text or "http-error"}
        return {
            "ok": False,
            "reason": body.get("reason", "http-error"),
            "member_id": body.get("member_id"),
            "trace_reference": body.get("trace_reference"),
            "revocation_tag": body.get("revocation_tag"),
            "version": body.get("version"),
            "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
        }

    body = resp.json()
    return {
        "ok": bool(body.get("ok", False)),
        "reason": body.get("reason", "ok"),
        "member_id": body.get("member_id"),
        "trace_reference": body.get("trace_reference"),
        "revocation_tag": body.get("revocation_tag"),
        "version": body.get("version"),
        "auth_cycle": body.get("auth_cycle"),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
    }


def execute_trace_and_revoke(agent: VehicleAgent, event_id: str, *, retry_strong: bool = True) -> dict[str, Any]:
    trace_result = request_trace_and_revoke(event_id)
    if not trace_result.get("ok"):
        return {
            "trace_ok": False,
            "trace_member_id": trace_result.get("member_id"),
            "trace_reference": trace_result.get("trace_reference"),
            "revocation_tag": trace_result.get("revocation_tag"),
            "version": trace_result.get("version"),
            "retry_ok": False,
            "retry_reason": trace_result.get("reason", "http-error"),
            "elapsed_ms": trace_result.get("elapsed_ms", 0.0),
        }

    retry: dict[str, Any] = {"ok": None, "reason": "skipped"}
    total_elapsed = float(trace_result.get("elapsed_ms", 0.0))
    if retry_strong:
        retry_start = time.perf_counter()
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
        total_elapsed += round((time.perf_counter() - retry_start) * 1000, 3)

    result = {
        "trace_ok": bool(trace_result.get("ok", False)),
        "trace_member_id": trace_result.get("member_id"),
        "trace_reference": trace_result.get("trace_reference"),
        "revocation_tag": trace_result.get("revocation_tag"),
        "version": trace_result.get("version"),
        "retry_ok": retry.get("ok", False) if retry_strong else False,
        "retry_reason": retry.get("reason"),
        "elapsed_ms": round(total_elapsed, 3),
    }
    return result
