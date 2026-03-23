from __future__ import annotations

import time
import uuid
from typing import Any

from flask import Flask, jsonify, request

from config import DEFAULT_DOMAIN, DEFAULT_REVOCATION_VERSION, RSU_HOST, RSU_PORT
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


def load_revocations() -> dict[str, Any]:
    data = store.load("rsu", "revocation_list.json", default=None)
    if data:
        return data
    data = {"version": DEFAULT_REVOCATION_VERSION, "revoked_tags": [], "updated_at": now_iso()}
    store.save(data, "rsu", "revocation_list.json")
    return data


@app.get("/context")
def get_context() -> tuple[Any, int]:
    rev = load_revocations()
    context = {
        "domain": DEFAULT_DOMAIN,
        "version": int(rev["version"]),
        "nonce": uuid.uuid4().hex,
        "issued_at": now_iso(),
    }
    return jsonify(context), 200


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

    step_start = time.perf_counter()
    rev = load_revocations()
    profile["revocation_check_ms"] = round((time.perf_counter() - step_start) * 1000, 3)
    if int(body["version"]) != int(rev["version"]):
        return jsonify({"ok": False, "reason": "version-mismatch"}), 409
    if int(body["revocation_tag"]) in rev.get("revoked_tags", []):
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
        "vehicle_id": body.get("vehicle_id"),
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

    step_start = time.perf_counter()
    event_id = f"evt-{uuid.uuid4().hex[:12]}"
    token = issue_token(
        domain=body["domain"],
        version=int(body["version"]),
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
            "issued_at": now_iso(),
        },
        "rsu",
        "strong_auth_events.jsonl",
    )
    profile["event_log_ms"] = round((time.perf_counter() - step_start) * 1000, 3)
    profile["total_ms"] = round((time.perf_counter() - total_start) * 1000, 3)

    response_body: dict[str, Any] = {"ok": True, "token": token, "event_id": event_id}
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

    step_start = time.perf_counter()
    ok, reason = verify_token(body["token"], body["tpm_pub_pem"])
    profile["token_verify_ms"] = round((time.perf_counter() - step_start) * 1000, 3)
    if not ok:
        return jsonify({"ok": False, "reason": reason}), 403

    payload = body["token"]["payload"]
    challenge = body["challenge"]
    step_start = time.perf_counter()
    if payload["domain"] != challenge.get("domain"):
        return jsonify({"ok": False, "reason": "domain-mismatch"}), 403
    if int(payload["version"]) != int(challenge.get("version")):
        return jsonify({"ok": False, "reason": "version-mismatch"}), 403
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
    rev = load_revocations()
    if int(payload["version"]) != int(rev["version"]):
        return jsonify({"ok": False, "reason": "token-version-stale"}), 403
    profile["revocation_version_check_ms"] = round((time.perf_counter() - step_start) * 1000, 3)
    profile["total_ms"] = round((time.perf_counter() - total_start) * 1000, 3)
    response_body: dict[str, Any] = {"ok": True, "reason": "ok"}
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

    rev = load_revocations()
    rev["version"] = int(body["version"])
    tags = set(int(item) for item in rev.get("revoked_tags", []))
    tags.add(int(body["revocation_tag"]))
    rev["revoked_tags"] = sorted(tags)
    rev["updated_at"] = now_iso()
    rev["last_event_id"] = body["event_id"]
    rev["last_member_id"] = body["member_id"]
    rev["last_trace_reference"] = body["trace_reference"]
    store.save(rev, "rsu", "revocation_list.json")
    logger.append(
        {
            "event": "revoke",
            "event_id": body["event_id"],
            "member_id": body["member_id"],
            "trace_reference": body["trace_reference"],
            "version": int(body["version"]),
            "revocation_tag": int(body["revocation_tag"]),
        },
        "rsu",
        "revocations.jsonl",
    )
    return jsonify({"ok": True, "version": rev["version"], "revoked_tags": rev["revoked_tags"]}), 200


if __name__ == "__main__":
    app.run(host=RSU_HOST, port=RSU_PORT, debug=False)
