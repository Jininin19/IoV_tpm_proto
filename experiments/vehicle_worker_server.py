from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any, Callable, TypeVar

from flask import Flask, jsonify, request

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from fast_auth_protocol import prepare_fast_auth_request, submit_fast_auth_request
from register_protocol import execute_register
from strong_auth_protocol import prepare_strong_auth_request, submit_strong_auth_request
from trace_revoke_protocol import execute_trace_and_revoke
from vehicle_agent import VehicleAgent

app = Flask(__name__)
HandlerResult = TypeVar("HandlerResult")


def _agent(vehicle_id: str) -> VehicleAgent:
    vehicle_id = str(vehicle_id or "").strip()
    if not vehicle_id:
        raise ValueError("vehicle_id must not be empty")
    return VehicleAgent(vehicle_id)


def _handle_api(stage: str, fn: Callable[[], Any]) -> Any:
    try:
        return fn()
    except Exception as exc:
        return jsonify({"ok": False, "stage": stage, "reason": str(exc)}), 500


@app.get("/api/health")
def health() -> Any:
    return jsonify({"ok": True, "service": "vehicle-worker"})


@app.get("/api/vehicle/state/<vehicle_id>")
def vehicle_state(vehicle_id: str) -> Any:
    return _handle_api(
        "vehicle_state",
        lambda: jsonify({"ok": True, "vehicle_id": vehicle_id, "state": _agent(vehicle_id).load_state()}),
    )


@app.post("/api/vehicle/register")
def vehicle_register() -> Any:
    def run() -> Any:
        body = request.get_json(force=True) or {}
        agent = _agent(body.get("vehicle_id", ""))
        return jsonify({"ok": True, "result": execute_register(agent)})

    return _handle_api("vehicle_register", run)


@app.post("/api/vehicle/strong-auth")
def vehicle_strong_auth() -> Any:
    def run() -> Any:
        body = request.get_json(force=True) or {}
        agent = _agent(body.get("vehicle_id", ""))
        request_core, context = prepare_strong_auth_request(agent)
        result = submit_strong_auth_request(agent, request_core, context=context, log_result=bool(body.get("log_result", False)))
        return jsonify({"ok": True, "result": result})

    return _handle_api("vehicle_strong_auth", run)


@app.post("/api/vehicle/fast-auth")
def vehicle_fast_auth() -> Any:
    def run() -> Any:
        body = request.get_json(force=True) or {}
        agent = _agent(body.get("vehicle_id", ""))
        request_payload, _context = prepare_fast_auth_request(agent)
        result = submit_fast_auth_request(agent, request_payload, log_result=bool(body.get("log_result", False)))
        return jsonify({"ok": True, "result": result})

    return _handle_api("vehicle_fast_auth", run)


@app.post("/api/vehicle/prepare-strong")
def vehicle_prepare_strong() -> Any:
    def run() -> Any:
        body = request.get_json(force=True) or {}
        agent = _agent(body.get("vehicle_id", ""))
        request_core, context = prepare_strong_auth_request(agent)
        return jsonify({"ok": True, "vehicle_id": agent.vehicle_id, "request_core": request_core, "context": context})

    return _handle_api("vehicle_prepare_strong", run)


@app.post("/api/vehicle/submit-strong")
def vehicle_submit_strong() -> Any:
    def run() -> Any:
        body = request.get_json(force=True) or {}
        agent = _agent(body.get("vehicle_id", ""))
        result = submit_strong_auth_request(
            agent,
            body.get("request_core") or {},
            context=body.get("context"),
            log_result=bool(body.get("log_result", False)),
        )
        return jsonify({"ok": True, "result": result})

    return _handle_api("vehicle_submit_strong", run)


@app.post("/api/vehicle/prepare-fast")
def vehicle_prepare_fast() -> Any:
    def run() -> Any:
        body = request.get_json(force=True) or {}
        agent = _agent(body.get("vehicle_id", ""))
        request_payload, context = prepare_fast_auth_request(agent)
        return jsonify({"ok": True, "vehicle_id": agent.vehicle_id, "request_payload": request_payload, "context": context})

    return _handle_api("vehicle_prepare_fast", run)


@app.post("/api/vehicle/submit-fast")
def vehicle_submit_fast() -> Any:
    def run() -> Any:
        body = request.get_json(force=True) or {}
        agent = _agent(body.get("vehicle_id", ""))
        result = submit_fast_auth_request(agent, body.get("request_payload") or {}, log_result=bool(body.get("log_result", False)))
        return jsonify({"ok": True, "result": result})

    return _handle_api("vehicle_submit_fast", run)


@app.post("/api/vehicle/trace-revoke")
def vehicle_trace_revoke() -> Any:
    def run() -> Any:
        body = request.get_json(force=True) or {}
        agent = _agent(body.get("vehicle_id", ""))
        result = execute_trace_and_revoke(agent, str(body.get("event_id", "")).strip())
        return jsonify({"ok": True, "result": result})

    return _handle_api("vehicle_trace_revoke", run)


if __name__ == "__main__":
    host = os.getenv("VEHICLE_WORKER_HOST", "0.0.0.0")
    port = int(os.getenv("VEHICLE_WORKER_PORT", "5090"))
    app.run(host=host, port=port, debug=False, threaded=True)
