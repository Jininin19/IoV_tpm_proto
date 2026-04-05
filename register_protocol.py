from __future__ import annotations

import time
from typing import Any

from crypto_utils import (
    build_device_binding,
    build_member_commitment,
    build_member_public_key,
    build_revocation_trapdoor,
    build_trace_reference,
    canonical_json,
    prove_member_commitment,
    rand_scalar,
)
from state_store import now_iso
from vehicle_agent import VehicleAgent


def _ensure_member_secrets(state: dict[str, Any], tpm_pub_pem: str) -> dict[str, int | str]:
    secret_state = state.get("member_secrets")
    if secret_state:
        return secret_state

    device_binding = build_device_binding(tpm_pub_pem)
    f_secret = rand_scalar()
    k_secret = rand_scalar()
    blind_r = rand_scalar()
    secret_state = {
        "f_secret": f_secret,
        "k_secret": k_secret,
        "blind_r": blind_r,
        "device_binding": device_binding,
        "member_public_key": build_member_public_key(f_secret),
        "trace_reference": build_trace_reference(build_member_public_key(f_secret)),
    }
    state["member_secrets"] = secret_state
    return secret_state


def execute_register(agent: VehicleAgent) -> dict[str, Any]:
    t0 = time.perf_counter()
    tpm_pub_pem = agent.ensure_identity()
    state = agent.load_state()
    secrets_state = _ensure_member_secrets(state, tpm_pub_pem)

    commitment = build_member_commitment(
        int(secrets_state["f_secret"]),
        int(secrets_state["k_secret"]),
        int(secrets_state["blind_r"]),
        int(secrets_state["device_binding"]),
    )
    commitment_proof = prove_member_commitment(
        commitment,
        int(secrets_state["f_secret"]),
        int(secrets_state["k_secret"]),
        int(secrets_state["blind_r"]),
        int(secrets_state["device_binding"]),
    )

    request_payload = {
        "tpm_pub_pem": tpm_pub_pem,
        "register_time": now_iso(),
        "member_public_key": secrets_state["member_public_key"],
        "trace_reference": secrets_state["trace_reference"],
        "commitment": commitment,
        "commitment_proof": commitment_proof,
        "revocation_trapdoor": build_revocation_trapdoor(int(secrets_state["k_secret"])),
    }
    request_payload["binding_signature"] = agent.tpm.sign(canonical_json(request_payload))

    resp = agent.issuer_post("/register", request_payload)
    resp.raise_for_status()
    body = resp.json()

    state["credential"] = body["credential"]
    state["member_id"] = body["member_id"]
    state["trace_reference"] = secrets_state["trace_reference"]
    agent.save_state(state)

    result = {
        "ok": body.get("ok", False),
        "vehicle_id": agent.vehicle_id,
        "member_id": body.get("member_id"),
        "trace_reference": secrets_state["trace_reference"],
        "tpm_mode": state.get("tpm_mode"),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
        "request_bytes": len(canonical_json(request_payload)),
        "response_bytes": len(canonical_json(body)),
    }
    agent.logger.append(result, "vehicle", agent.vehicle_id, "register.jsonl")
    return result
