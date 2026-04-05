from __future__ import annotations

import json
import os
from datetime import datetime
from pathlib import Path
from typing import Any

import requests
from flask import Flask, jsonify, request, send_from_directory

from config import ISSUER_URL, RSU_URL, TA_URL
from fast_auth_protocol import execute_fast_auth
from register_protocol import execute_register
from state_store import JsonLogger, JsonStore
from strong_auth_protocol import execute_strong_auth
from trace_revoke_protocol import execute_trace_and_revoke
from vehicle_agent import VehicleAgent

SHOWCASE_DIR = Path(__file__).resolve().parent / "thesis_showcase"
store = JsonStore()
logger = JsonLogger()
app = Flask(__name__, static_folder=str(SHOWCASE_DIR), static_url_path="")

MODULE_LOGS: dict[str, list[tuple[str, tuple[str, ...]]]] = {
    "register": [
        ("vehicle.register.jsonl", ("vehicle", "{vehicle_id}", "register.jsonl")),
        ("issuer.register.jsonl", ("issuer", "register.jsonl")),
    ],
    "strong-auth": [
        ("vehicle.strong_auth.jsonl", ("vehicle", "{vehicle_id}", "strong_auth.jsonl")),
        ("rsu.strong_auth_events.jsonl", ("rsu", "strong_auth_events.jsonl")),
    ],
    "fast-auth": [
        ("vehicle.fast_auth.jsonl", ("vehicle", "{vehicle_id}", "fast_auth.jsonl")),
    ],
    "trace-revoke": [
        ("ta.trace_revoke.jsonl", ("ta", "trace_revoke.jsonl")),
        ("rsu.revocations.jsonl", ("rsu", "revocations.jsonl")),
        ("vehicle.strong_auth.jsonl", ("vehicle", "{vehicle_id}", "strong_auth.jsonl")),
    ],
}


def _now_display() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _vehicle_state(vehicle_id: str) -> dict[str, Any]:
    return store.load("vehicle", vehicle_id, "state.json", default={}) or {}


def _known_vehicle_ids() -> list[str]:
    vehicle_root = store.base_dir / "vehicle"
    if not vehicle_root.exists():
        return []
    return sorted(
        path.name
        for path in vehicle_root.iterdir()
        if path.is_dir() and (path / "state.json").exists()
    )


def _find_vehicle_by_event_id(event_id: str) -> str | None:
    target = event_id.strip()
    if not target:
        return None

    for vehicle_id in _known_vehicle_ids():
        state = _vehicle_state(vehicle_id)
        if str(state.get("last_event_id", "")).strip() == target:
            return vehicle_id

        token_payload = ((state.get("token") or {}).get("payload") or {})
        if str(token_payload.get("event_id", "")).strip() == target:
            return vehicle_id

    return None


def _tail_jsonl(path: Path, limit: int = 6) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines()[-limit:]:
        try:
            records.append(json.loads(line))
        except json.JSONDecodeError:
            records.append({"raw": line})
    return records


def _summarize_state(state: dict[str, Any]) -> dict[str, Any]:
    token = state.get("token") or {}
    token_payload = token.get("payload") or {}
    return {
        "vehicle_id": state.get("vehicle_id"),
        "tpm_mode": state.get("tpm_mode"),
        "created_at": state.get("created_at"),
        "member_id": state.get("member_id"),
        "trace_reference": state.get("trace_reference"),
        "credential_ready": bool(state.get("credential")),
        "token_ready": bool(token),
        "token_id": token_payload.get("token_id"),
        "token_event_id": token_payload.get("event_id"),
        "token_version": token_payload.get("version"),
        "last_event_id": state.get("last_event_id"),
    }


def _collect_logs(module_id: str, vehicle_id: str) -> dict[str, list[dict[str, Any]]]:
    logs: dict[str, list[dict[str, Any]]] = {}
    for label, parts_template in MODULE_LOGS.get(module_id, []):
        parts = tuple(part.format(vehicle_id=vehicle_id) for part in parts_template)
        logs[label] = _tail_jsonl(logger.base_dir.joinpath(*parts))
    return logs


def _probe_get(label: str, url: str, expected_codes: set[int]) -> dict[str, Any]:
    try:
        response = requests.get(url, timeout=1.5)
        ok = response.status_code in expected_codes
        payload: dict[str, Any] = {}
        try:
            payload = response.json()
        except ValueError:
            payload = {}

        message = f"不可用，HTTP {response.status_code}"
        if ok and label == "Issuer":
            message = "在线，成员解析接口可达"
        elif ok and label == "RSU":
            version = payload.get("version")
            message = f"在线，撤销版本 v{version}" if version is not None else "在线，上下文接口可达"
        elif ok:
            message = f"在线，HTTP {response.status_code}"

        return {
            "label": label,
            "url": url,
            "ok": ok,
            "message": message,
            "meta": payload,
        }
    except requests.RequestException as exc:
        return {
            "label": label,
            "url": url,
            "ok": False,
            "message": f"不可达：{exc}",
        }


def _probe_post(label: str, url: str, payload: dict[str, Any], expected_codes: set[int]) -> dict[str, Any]:
    try:
        response = requests.post(url, json=payload, timeout=1.5)
        ok = response.status_code in expected_codes

        message = f"不可用，HTTP {response.status_code}"
        if ok and label == "TA":
            message = "在线，等待 event_id 请求"
        elif ok:
            message = f"在线，HTTP {response.status_code}"

        return {
            "label": label,
            "url": url,
            "ok": ok,
            "message": message,
        }
    except requests.RequestException as exc:
        return {
            "label": label,
            "url": url,
            "ok": False,
            "message": f"不可达：{exc}",
        }


def _service_status() -> dict[str, Any]:
    issuer = _probe_get("Issuer", f"{ISSUER_URL}/member/resolve/__health__", {404})
    rsu = _probe_get("RSU", f"{RSU_URL}/context", {200})
    ta = _probe_post("TA", f"{TA_URL}/trace-and-revoke", {}, {400})
    return {
        "checked_at": _now_display(),
        "items": {
            "issuer": issuer,
            "rsu": rsu,
            "ta": ta,
        },
    }


def _error_response(module_id: str, vehicle_id: str, exc: Exception, status_code: int) -> tuple[Any, int]:
    error_text = str(exc) or exc.__class__.__name__
    return (
        jsonify(
            {
                "ok": False,
                "module": module_id,
                "vehicle_id": vehicle_id,
                "error": error_text,
                "result": {"reason": error_text},
                "state": _summarize_state(_vehicle_state(vehicle_id)) if vehicle_id else {},
                "logs": _collect_logs(module_id, vehicle_id) if vehicle_id else {},
                "services": _service_status(),
            }
        ),
        status_code,
    )


def _success_response(module_id: str, vehicle_id: str, result: dict[str, Any]) -> dict[str, Any]:
    return {
        "ok": bool(result.get("ok", result.get("trace_ok", False))),
        "module": module_id,
        "vehicle_id": vehicle_id,
        "result": result,
        "state": _summarize_state(_vehicle_state(vehicle_id)),
        "logs": _collect_logs(module_id, vehicle_id),
        "services": _service_status(),
    }


def _require_vehicle_id(body: dict[str, Any]) -> str | None:
    vehicle_id = str(body.get("vehicle_id", "")).strip()
    return vehicle_id or None


def _resolve_vehicle_context(body: dict[str, Any], *, event_id: str = "") -> str | None:
    explicit_vehicle_id = _require_vehicle_id(body)
    if explicit_vehicle_id:
        return explicit_vehicle_id

    matched_vehicle_id = _find_vehicle_by_event_id(event_id)
    if matched_vehicle_id:
        return matched_vehicle_id

    vehicle_ids = _known_vehicle_ids()
    if len(vehicle_ids) == 1:
        return vehicle_ids[0]

    return None


@app.get("/api/health")
def api_health() -> Any:
    return jsonify({"ok": True, "services": _service_status()})


@app.get("/api/state/<vehicle_id>")
def api_state(vehicle_id: str) -> Any:
    module_id = request.args.get("module", "register")
    return jsonify(
        {
            "ok": True,
            "module": module_id,
            "vehicle_id": vehicle_id,
            "state": _summarize_state(_vehicle_state(vehicle_id)),
            "logs": _collect_logs(module_id, vehicle_id),
            "services": _service_status(),
            "message": "state-loaded",
        }
    )


@app.post("/api/register")
def api_register() -> tuple[Any, int]:
    body = request.get_json(force=True) or {}
    vehicle_id = _require_vehicle_id(body)
    if not vehicle_id:
        return _error_response("register", "", ValueError("vehicle_id 不能为空"), 400)

    try:
        result = execute_register(VehicleAgent(vehicle_id))
    except requests.HTTPError as exc:
        if exc.response is not None:
            try:
                error_body = exc.response.json()
                return _error_response("register", vehicle_id, RuntimeError(error_body.get("reason", "http-error")), exc.response.status_code)
            except ValueError:
                return _error_response("register", vehicle_id, exc, exc.response.status_code)
        return _error_response("register", vehicle_id, exc, 502)
    except Exception as exc:
        return _error_response("register", vehicle_id, exc, 500)

    return jsonify(_success_response("register", vehicle_id, result)), 200


@app.post("/api/strong-auth")
def api_strong_auth() -> tuple[Any, int]:
    body = request.get_json(force=True) or {}
    vehicle_id = _resolve_vehicle_context(body)
    if not vehicle_id:
        return _error_response("strong-auth", "", ValueError("缺少车辆上下文，请先完成车辆注册"), 400)

    try:
        result = execute_strong_auth(VehicleAgent(vehicle_id))
    except requests.HTTPError as exc:
        if exc.response is not None:
            try:
                error_body = exc.response.json()
                return _error_response("strong-auth", vehicle_id, RuntimeError(error_body.get("reason", "http-error")), exc.response.status_code)
            except ValueError:
                return _error_response("strong-auth", vehicle_id, exc, exc.response.status_code)
        return _error_response("strong-auth", vehicle_id, exc, 502)
    except Exception as exc:
        return _error_response("strong-auth", vehicle_id, exc, 500)

    return jsonify(_success_response("strong-auth", vehicle_id, result)), 200


@app.post("/api/fast-auth")
def api_fast_auth() -> tuple[Any, int]:
    body = request.get_json(force=True) or {}
    vehicle_id = _resolve_vehicle_context(body)
    if not vehicle_id:
        return _error_response("fast-auth", "", ValueError("缺少车辆上下文，请先完成强认证"), 400)

    try:
        result = execute_fast_auth(VehicleAgent(vehicle_id))
    except requests.HTTPError as exc:
        if exc.response is not None:
            try:
                error_body = exc.response.json()
                return _error_response("fast-auth", vehicle_id, RuntimeError(error_body.get("reason", "http-error")), exc.response.status_code)
            except ValueError:
                return _error_response("fast-auth", vehicle_id, exc, exc.response.status_code)
        return _error_response("fast-auth", vehicle_id, exc, 502)
    except Exception as exc:
        return _error_response("fast-auth", vehicle_id, exc, 500)

    return jsonify(_success_response("fast-auth", vehicle_id, result)), 200


@app.post("/api/trace-revoke")
def api_trace_revoke() -> tuple[Any, int]:
    body = request.get_json(force=True) or {}
    event_id = str(body.get("event_id", "")).strip()
    vehicle_id = _resolve_vehicle_context(body, event_id=event_id)

    if not vehicle_id:
        return _error_response("trace-revoke", "", ValueError("缺少车辆上下文，无法关联撤销流程"), 400)

    if not event_id:
        event_id = str(_vehicle_state(vehicle_id).get("last_event_id", "")).strip()
    if not event_id:
        return _error_response("trace-revoke", vehicle_id, ValueError("缺少 event_id，且车辆状态中没有 last_event_id"), 400)

    try:
        result = execute_trace_and_revoke(VehicleAgent(vehicle_id), event_id)
    except Exception as exc:
        return _error_response("trace-revoke", vehicle_id, exc, 500)

    return jsonify(_success_response("trace-revoke", vehicle_id, result)), 200


@app.get("/")
def root() -> Any:
    return send_from_directory(SHOWCASE_DIR, "index.html")


@app.get("/<path:path>")
def static_files(path: str) -> Any:
    target = SHOWCASE_DIR / path
    if target.exists() and target.is_file():
        return send_from_directory(SHOWCASE_DIR, path)
    return send_from_directory(SHOWCASE_DIR, "index.html")


if __name__ == "__main__":
    host = os.getenv("SHOWCASE_HOST", "0.0.0.0")
    port = int(os.getenv("SHOWCASE_PORT", "5080"))
    app.run(host=host, port=port, debug=False)
