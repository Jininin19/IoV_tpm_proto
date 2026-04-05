from __future__ import annotations

import threading
import time
import uuid
from copy import deepcopy
from typing import Any

from flask import Flask, jsonify, request

from config import (
    DEFAULT_AUTH_CYCLE,
    DEFAULT_DOMAIN,
    DEFAULT_REVOCATION_VERSION,
    NONCE_TTL_SECONDS,
    RSU_HOST,
    RSU_PORT,
)
from crypto_utils import (
    canonical_json,
    issue_token,
    verify_member_credential,
    verify_rsa_signature,
    verify_strong_auth_proof,
    verify_token,
)
from state_store import JsonLogger, JsonStore, now_iso

app = Flask(__name__)
store = JsonStore()
logger = JsonLogger()
RUNTIME_LOCK = threading.RLock()


def _default_revocations() -> dict[str, Any]:
    return {
        "version": DEFAULT_REVOCATION_VERSION,
        "revoked_tags": [],
        "updated_at": now_iso(),
    }


def _default_context_state() -> dict[str, Any]:
    return {
        "auth_cycle": DEFAULT_AUTH_CYCLE,
        "nonces": {},
        "updated_at": now_iso(),
    }


def _load_revocations_from_disk() -> dict[str, Any]:
    try:
        data = store.load("rsu", "revocation_list.json", default=None)
    except Exception:
        data = None
    if not data:
        data = _default_revocations()
        store.save(data, "rsu", "revocation_list.json")
    data.setdefault("version", DEFAULT_REVOCATION_VERSION)
    data.setdefault("revoked_tags", [])
    data.setdefault("updated_at", now_iso())
    return data


def _load_context_from_disk() -> dict[str, Any]:
    try:
        data = store.load("rsu", "context_state.json", default=None)
    except Exception:
        data = None
    if not data:
        data = _default_context_state()
        store.save(data, "rsu", "context_state.json")
    data.setdefault("auth_cycle", DEFAULT_AUTH_CYCLE)
    data.setdefault("nonces", {})
    data.setdefault("updated_at", now_iso())
    return data


def _cleanup_nonces(nonces: dict[str, Any], now_ts: float | None = None) -> dict[str, Any]:
    now_ts = float(now_ts or time.time())
    retained: dict[str, Any] = {}
    for nonce, meta in (nonces or {}).items():
        issued_at = float(meta.get("issued_at", 0.0))
        if now_ts - issued_at <= NONCE_TTL_SECONDS:
            retained[nonce] = meta
    return retained


_REVOCATION_STATE = _load_revocations_from_disk()
_CONTEXT_STATE = _load_context_from_disk()
_CONTEXT_STATE["nonces"] = _cleanup_nonces(_CONTEXT_STATE.get("nonces", {}))


def _snapshot_runtime_state() -> dict[str, Any]:
    return {
        "domain": DEFAULT_DOMAIN,
        "version": int(_REVOCATION_STATE["version"]),
        "auth_cycle": int(_CONTEXT_STATE.get("auth_cycle", DEFAULT_AUTH_CYCLE)),
        "revoked_tags": list(_REVOCATION_STATE.get("revoked_tags", [])),
        "updated_at": max(str(_REVOCATION_STATE.get("updated_at", "")), str(_CONTEXT_STATE.get("updated_at", ""))),
        "last_event_id": _REVOCATION_STATE.get("last_event_id"),
        "last_member_id": _REVOCATION_STATE.get("last_member_id"),
        "last_trace_reference": _REVOCATION_STATE.get("last_trace_reference"),
    }


def _persist_revocations() -> None:
    _REVOCATION_STATE["updated_at"] = now_iso()
    store.save(deepcopy(_REVOCATION_STATE), "rsu", "revocation_list.json")


def _persist_context_state() -> None:
    _CONTEXT_STATE["updated_at"] = now_iso()
    _CONTEXT_STATE["nonces"] = _cleanup_nonces(_CONTEXT_STATE.get("nonces", {}))
    store.save(deepcopy(_CONTEXT_STATE), "rsu", "context_state.json")


def load_runtime_state() -> dict[str, Any]:
    with RUNTIME_LOCK:
        _CONTEXT_STATE["nonces"] = _cleanup_nonces(_CONTEXT_STATE.get("nonces", {}))
        return _snapshot_runtime_state()


def issue_context_nonce() -> tuple[str, int]:
    with RUNTIME_LOCK:
        _CONTEXT_STATE["nonces"] = _cleanup_nonces(_CONTEXT_STATE.get("nonces", {}))
        nonce = uuid.uuid4().hex
        _CONTEXT_STATE["nonces"][nonce] = {"issued_at": time.time(), "used": False}
        auth_cycle = int(_CONTEXT_STATE.get("auth_cycle", DEFAULT_AUTH_CYCLE))
        return nonce, auth_cycle


def consume_context_nonce(nonce: str) -> tuple[bool, str]:
    with RUNTIME_LOCK:
        now_ts = time.time()
        _CONTEXT_STATE["nonces"] = _cleanup_nonces(_CONTEXT_STATE.get("nonces", {}), now_ts)
        entry = (_CONTEXT_STATE.get("nonces") or {}).get(nonce)
        if not entry:
            return False, "unknown-nonce"
        if now_ts - float(entry.get("issued_at", 0.0)) > NONCE_TTL_SECONDS:
            return False, "stale-nonce"
        if bool(entry.get("used")):
            return False, "replay-detected"
        entry["used"] = True
        entry["used_at"] = now_ts
        return True, "ok"


@app.get("/context")
def get_context() -> tuple[Any, int]:
    try:
        with RUNTIME_LOCK:
            nonce, auth_cycle = issue_context_nonce()
            version = int(_REVOCATION_STATE["version"])
        context = {
            "domain": DEFAULT_DOMAIN,
            "version": version,
            "auth_cycle": auth_cycle,
            "nonce": nonce,
            "issued_at": now_iso(),
        }
        return jsonify(context), 200
    except Exception as exc:
        app.logger.exception("failed to issue context")
        return jsonify({"ok": False, "reason": f"context-state-error: {exc}"}), 500


@app.get("/admin/runtime-state")
def admin_runtime_state() -> tuple[Any, int]:
    try:
        return jsonify({"ok": True, **load_runtime_state()}), 200
    except Exception as exc:
        app.logger.exception("failed to load runtime state")
        return jsonify({"ok": False, "reason": f"runtime-state-error: {exc}"}), 500


@app.post("/strong-auth")
def strong_auth() -> tuple[Any, int]:
    total_start = time.perf_counter()
    body = request.get_json(force=True)
    profile_enabled = bool(body.get("profile"))
    profile: dict[str, float] = {}
    required = [
        "credential",
        "domain",
        "version",
        "nonce",
        "tpm_pub_pem",
        "revocation_tag",
        "trace_handle",
        "proof",
        "proof_signature",
    ]
    missing = [field for field in required if body.get(field) in (None, "")]
    if missing:
        return jsonify({"ok": False, "reason": "missing-fields", "fields": missing}), 400

    nonce_ok, nonce_reason = consume_context_nonce(str(body["nonce"]))
    if not nonce_ok:
        return jsonify({"ok": False, "reason": nonce_reason}), 403

    step_start = time.perf_counter()
    with RUNTIME_LOCK:
        current_version = int(_REVOCATION_STATE["version"])
        revoked_tags = set(int(item) for item in _REVOCATION_STATE.get("revoked_tags", []))
    profile["revocation_check_ms"] = round((time.perf_counter() - step_start) * 1000, 3)
    if int(body["version"]) != current_version:
        return jsonify({"ok": False, "reason": "version-mismatch"}), 409
    if int(body["revocation_tag"]) in revoked_tags:
        return jsonify({"ok": False, "reason": "revoked"}), 403

    step_start = time.perf_counter()
    if not verify_member_credential(body["credential"]):
        return jsonify({"ok": False, "reason": "invalid-credential"}), 400
    profile["credential_verify_ms"] = round((time.perf_counter() - step_start) * 1000, 3)

    step_start = time.perf_counter()
    if not verify_strong_auth_proof(
        credential=body["credential"],
        domain=body["domain"],
        version=int(body["version"]),
        nonce=body["nonce"],
        tpm_pub_pem=body["tpm_pub_pem"],
        revocation_tag=int(body["revocation_tag"]),
        trace_handle=body["trace_handle"],
        proof=body["proof"],
    ):
        return jsonify({"ok": False, "reason": "invalid-strong-proof"}), 400
    profile["proof_verify_ms"] = round((time.perf_counter() - step_start) * 1000, 3)

    signed_core = {
        "credential": body["credential"],
        "domain": body["domain"],
        "version": body["version"],
        "nonce": body["nonce"],
        "tpm_pub_pem": body["tpm_pub_pem"],
        "revocation_tag": body["revocation_tag"],
        "trace_handle": body["trace_handle"],
        "proof": body["proof"],
    }
    step_start = time.perf_counter()
    if not verify_rsa_signature(
        body["tpm_pub_pem"],
        canonical_json(signed_core),
        body["proof_signature"],
    ):
        return jsonify({"ok": False, "reason": "invalid-proof-signature"}), 400
    profile["holder_signature_verify_ms"] = round((time.perf_counter() - step_start) * 1000, 3)

    with RUNTIME_LOCK:
        current_auth_cycle = int(_CONTEXT_STATE.get("auth_cycle", DEFAULT_AUTH_CYCLE))

    step_start = time.perf_counter()
    event_id = f"evt-{uuid.uuid4().hex[:12]}"
    token = issue_token(
        domain=body["domain"],
        version=int(body["version"]),
        auth_cycle=current_auth_cycle,
        tpm_pub_pem=body["tpm_pub_pem"],
        event_id=event_id,
    )
    profile["token_issue_ms"] = round((time.perf_counter() - step_start) * 1000, 3)

    step_start = time.perf_counter()
    logger.append(
        {
            "event_id": event_id,
            "trace_handle": body["trace_handle"],
            "revocation_tag": int(body["revocation_tag"]),
            "domain": body["domain"],
            "version": int(body["version"]),
            "auth_cycle": current_auth_cycle,
            "issued_at": now_iso(),
        },
        "rsu",
        "strong_auth_events.jsonl",
    )
    profile["event_log_ms"] = round((time.perf_counter() - step_start) * 1000, 3)
    profile["total_ms"] = round((time.perf_counter() - total_start) * 1000, 3)

    response_body: dict[str, Any] = {
        "ok": True,
        "token": token,
        "event_id": event_id,
        "auth_cycle": current_auth_cycle,
    }
    if profile_enabled:
        response_body["profile"] = profile
    return jsonify(response_body), 200


@app.post("/fast-auth")
def fast_auth() -> tuple[Any, int]:
    total_start = time.perf_counter()
    body = request.get_json(force=True)
    profile_enabled = bool(body.get("profile"))
    profile: dict[str, float] = {}
    required = ["token", "challenge", "holder_signature", "tpm_pub_pem"]
    missing = [field for field in required if body.get(field) in (None, "")]
    if missing:
        return jsonify({"ok": False, "reason": "missing-fields", "fields": missing}), 400

    challenge = body["challenge"]
    if not isinstance(challenge, dict) or not challenge.get("nonce"):
        return jsonify({"ok": False, "reason": "missing-fields", "fields": ["challenge.nonce"]}), 400
    nonce_ok, nonce_reason = consume_context_nonce(str(challenge["nonce"]))
    if not nonce_ok:
        return jsonify({"ok": False, "reason": nonce_reason}), 403

    step_start = time.perf_counter()
    ok, reason = verify_token(body["token"], body["tpm_pub_pem"])
    profile["token_verify_ms"] = round((time.perf_counter() - step_start) * 1000, 3)
    if not ok:
        return jsonify({"ok": False, "reason": reason}), 403

    payload = body["token"]["payload"]
    step_start = time.perf_counter()
    if payload["domain"] != challenge.get("domain"):
        return jsonify({"ok": False, "reason": "domain-mismatch"}), 403
    if int(payload["version"]) != int(challenge.get("version")):
        return jsonify({"ok": False, "reason": "version-mismatch"}), 403
    if int(payload.get("auth_cycle", 0)) != int(challenge.get("auth_cycle", -1)):
        return jsonify({"ok": False, "reason": "auth-cycle-mismatch"}), 403
    if payload["token_id"] != challenge.get("token_id"):
        return jsonify({"ok": False, "reason": "token-id-mismatch"}), 403
    if payload["event_id"] != challenge.get("event_id"):
        return jsonify({"ok": False, "reason": "event-id-mismatch"}), 403
    profile["challenge_match_ms"] = round((time.perf_counter() - step_start) * 1000, 3)

    step_start = time.perf_counter()
    if not verify_rsa_signature(
        body["tpm_pub_pem"],
        canonical_json(challenge),
        body["holder_signature"],
    ):
        return jsonify({"ok": False, "reason": "invalid-holder-signature"}), 400
    profile["holder_signature_verify_ms"] = round((time.perf_counter() - step_start) * 1000, 3)

    step_start = time.perf_counter()
    with RUNTIME_LOCK:
        current_auth_cycle = int(_CONTEXT_STATE.get("auth_cycle", DEFAULT_AUTH_CYCLE))
    if int(payload.get("auth_cycle", 0)) != current_auth_cycle:
        return jsonify({"ok": False, "reason": "auth-cycle-stale"}), 403
    profile["auth_cycle_check_ms"] = round((time.perf_counter() - step_start) * 1000, 3)
    profile["total_ms"] = round((time.perf_counter() - total_start) * 1000, 3)

    response_body: dict[str, Any] = {
        "ok": True,
        "reason": "ok",
        "auth_cycle": current_auth_cycle,
    }
    if profile_enabled:
        response_body["profile"] = profile
    return jsonify(response_body), 200


@app.post("/admin/revoke")
def admin_revoke() -> tuple[Any, int]:
    body = request.get_json(force=True)
    required = ["event_id", "version", "revocation_tag", "member_id", "trace_reference"]
    missing = [field for field in required if body.get(field) in (None, "")]
    if missing:
        return jsonify({"ok": False, "reason": "missing-fields", "fields": missing}), 400

    with RUNTIME_LOCK:
        _REVOCATION_STATE["version"] = int(body["version"])
        tags = set(int(item) for item in _REVOCATION_STATE.get("revoked_tags", []))
        tags.add(int(body["revocation_tag"]))
        _REVOCATION_STATE["revoked_tags"] = sorted(tags)
        _REVOCATION_STATE["last_event_id"] = body["event_id"]
        _REVOCATION_STATE["last_member_id"] = body["member_id"]
        _REVOCATION_STATE["last_trace_reference"] = body["trace_reference"]
        _persist_revocations()
        version = int(_REVOCATION_STATE["version"])
        auth_cycle = int(_CONTEXT_STATE.get("auth_cycle", DEFAULT_AUTH_CYCLE))
        revoked_tags = list(_REVOCATION_STATE["revoked_tags"])
    logger.append(
        {
            "event": "revoke",
            "event_id": body["event_id"],
            "member_id": body["member_id"],
            "trace_reference": body["trace_reference"],
            "version": version,
            "revocation_tag": int(body["revocation_tag"]),
        },
        "rsu",
        "revocations.jsonl",
    )
    return jsonify({"ok": True, "version": version, "auth_cycle": auth_cycle, "revoked_tags": revoked_tags}), 200


@app.post("/admin/advance-cycle")
def admin_advance_cycle() -> tuple[Any, int]:
    body = request.get_json(silent=True) or {}
    with RUNTIME_LOCK:
        current_cycle = int(_CONTEXT_STATE.get("auth_cycle", DEFAULT_AUTH_CYCLE))
        next_cycle = body.get("auth_cycle")
        if next_cycle is None:
            next_cycle = current_cycle + 1
        next_cycle = max(current_cycle + 1, int(next_cycle)) if int(next_cycle) <= current_cycle else int(next_cycle)
        _CONTEXT_STATE["auth_cycle"] = next_cycle
        _CONTEXT_STATE["nonces"] = {}
        _persist_context_state()
        runtime = _snapshot_runtime_state()
    logger.append(
        {
            "event": "advance-auth-cycle",
            "previous_auth_cycle": current_cycle,
            "auth_cycle": next_cycle,
            "issued_at": now_iso(),
        },
        "rsu",
        "runtime_admin.jsonl",
    )
    return jsonify({"ok": True, **runtime}), 200


@app.post("/admin/reset-runtime")
def admin_reset_runtime() -> tuple[Any, int]:
    body = request.get_json(silent=True) or {}
    version = int(body.get("version", DEFAULT_REVOCATION_VERSION))
    auth_cycle = int(body.get("auth_cycle", DEFAULT_AUTH_CYCLE))
    clear_revocations = bool(body.get("clear_revocations", True))

    with RUNTIME_LOCK:
        revoked_tags = [] if clear_revocations else list(_REVOCATION_STATE.get("revoked_tags", []))
        _REVOCATION_STATE.clear()
        _REVOCATION_STATE.update(
            {
                "version": version,
                "revoked_tags": revoked_tags,
                "updated_at": now_iso(),
            }
        )
        _CONTEXT_STATE.clear()
        _CONTEXT_STATE.update(
            {
                "auth_cycle": auth_cycle,
                "nonces": {},
                "updated_at": now_iso(),
            }
        )
        _persist_revocations()
        _persist_context_state()
        runtime = _snapshot_runtime_state()
    logger.append(
        {
            "event": "reset-runtime",
            "version": version,
            "auth_cycle": auth_cycle,
            "clear_revocations": clear_revocations,
        },
        "rsu",
        "runtime_admin.jsonl",
    )
    return jsonify({"ok": True, **runtime}), 200


if __name__ == "__main__":
    app.run(host=RSU_HOST, port=RSU_PORT, debug=False, threaded=True)
