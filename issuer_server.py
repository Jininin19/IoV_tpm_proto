from __future__ import annotations

import uuid
from typing import Any

from flask import Flask, jsonify, request

from config import ISSUER_HOST, ISSUER_PORT
from crypto_utils import (
    build_device_binding,
    build_trace_reference,
    canonical_json,
    issue_member_credential,
    verify_member_commitment_proof,
    verify_rsa_signature,
)
from state_store import JsonLogger, JsonStore, now_iso

app = Flask(__name__)
store = JsonStore()
logger = JsonLogger()


@app.post("/register")
def register() -> tuple[Any, int]:
    body = request.get_json(force=True)
    required = [
        "tpm_pub_pem",
        "binding_signature",
        "register_time",
        "member_public_key",
        "trace_reference",
        "commitment",
        "commitment_proof",
        "revocation_trapdoor",
    ]
    missing = [field for field in required if body.get(field) in (None, "")]
    if missing:
        return jsonify({"ok": False, "reason": "missing-fields", "fields": missing}), 400

    verify_payload = {
        "tpm_pub_pem": body["tpm_pub_pem"],
        "register_time": body["register_time"],
        "member_public_key": body["member_public_key"],
        "trace_reference": body["trace_reference"],
        "commitment": body["commitment"],
        "commitment_proof": body["commitment_proof"],
        "revocation_trapdoor": body["revocation_trapdoor"],
    }
    if not verify_rsa_signature(
        body["tpm_pub_pem"],
        canonical_json(verify_payload),
        body["binding_signature"],
    ):
        return jsonify({"ok": False, "reason": "invalid-binding-signature"}), 400

    device_binding = build_device_binding(body["tpm_pub_pem"])
    if body["trace_reference"] != build_trace_reference(body["member_public_key"]):
        return jsonify({"ok": False, "reason": "invalid-trace-reference"}), 400
    if not verify_member_commitment_proof(body["commitment"], device_binding, body["commitment_proof"]):
        return jsonify({"ok": False, "reason": "invalid-commitment-proof"}), 400

    credential = issue_member_credential(int(body["commitment"]), device_binding)
    member_id = f"mem-{uuid.uuid4().hex[:12]}"

    registry = store.load("issuer", "member_registry.json", default={}) or {}
    registry[body["trace_reference"]] = {
        "member_id": member_id,
        "trace_reference": body["trace_reference"],
        "member_public_key": body.get("member_public_key"),
        "tpm_pub_pem": body["tpm_pub_pem"],
        "device_binding": device_binding,
        "revocation_trapdoor": body["revocation_trapdoor"],
        "credential_commitment": body["commitment"],
        "registered_at": now_iso(),
    }
    store.save(registry, "issuer", "member_registry.json")

    logger.append(
        {
            "event": "register",
            "member_id": member_id,
            "trace_reference": body["trace_reference"],
            "member_public_key": body.get("member_public_key"),
        },
        "issuer",
        "register.jsonl",
    )
    return jsonify({"ok": True, "credential": credential, "member_id": member_id}), 200


@app.get("/member/resolve/<trace_reference>")
def resolve_member(trace_reference: str) -> tuple[Any, int]:
    registry = store.load("issuer", "member_registry.json", default={}) or {}
    item = registry.get(trace_reference)
    if not item:
        return jsonify({"ok": False, "reason": "member-not-found"}), 404
    return jsonify({"ok": True, "member": item}), 200


if __name__ == "__main__":
    app.run(host=ISSUER_HOST, port=ISSUER_PORT, debug=False)
