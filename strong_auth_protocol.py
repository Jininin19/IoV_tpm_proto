from __future__ import annotations

import time
from typing import Any

from crypto_utils import (
    build_revocation_tag,
    build_strong_auth_proof,
    build_trace_handle,
    canonical_json,
)
from vehicle_agent import VehicleAgent


def execute_strong_auth(agent: VehicleAgent) -> dict[str, Any]:
    state = agent.load_state()
    credential = state.get("credential")
    secrets_state = state.get("member_secrets")
    if not credential or not secrets_state:
        raise RuntimeError("missing credential or member secrets, run register first")

    t0 = time.perf_counter()
    ctx_resp = agent.rsu_get("/context")
    ctx_resp.raise_for_status()
    context = ctx_resp.json()

    domain = context["domain"]
    version = int(context["version"])
    trace_handle = build_trace_handle(int(secrets_state["f_secret"]))
    revocation_tag = build_revocation_tag(version, domain, int(secrets_state["k_secret"]))
    proof = build_strong_auth_proof(
        credential=credential,
        domain=domain,
        version=version,
        nonce=context["nonce"],
        f_secret=int(secrets_state["f_secret"]),
        k_secret=int(secrets_state["k_secret"]),
        blind_r=int(secrets_state["blind_r"]),
        trace_handle=trace_handle,
        revocation_tag=revocation_tag,
    )

    request_core = {
        "vehicle_id": agent.vehicle_id,
        "credential": credential,
        "domain": domain,
        "version": version,
        "nonce": context["nonce"],
        "tpm_pub_pem": state["tpm_pub_pem"],
        "revocation_tag": revocation_tag,
        "trace_handle": trace_handle,
        "proof": proof,
    }
    request_core["proof_signature"] = agent.tpm.sign(canonical_json(request_core))

    resp = agent.rsu_post("/strong-auth", request_core)
    resp.raise_for_status()
    body = resp.json()
    if body.get("ok"):
        state["token"] = body["token"]
        state["last_context"] = context
        state["last_event_id"] = body.get("event_id")
        agent.save_state(state)

    result = {
        "ok": body.get("ok", False),
        "reason": body.get("reason", "ok"),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
        "request_bytes": len(canonical_json(request_core)),
        "response_bytes": len(canonical_json(body)),
        "event_id": body.get("event_id"),
        "version": version,
    }
    agent.logger.append(result, "vehicle", agent.vehicle_id, "strong_auth.jsonl")
    return result
