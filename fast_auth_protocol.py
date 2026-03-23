from __future__ import annotations

import time
from typing import Any

from crypto_utils import canonical_json
from vehicle_agent import VehicleAgent


def execute_fast_auth(agent: VehicleAgent) -> dict[str, Any]:
    state = agent.load_state()
    token = state.get("token")
    if not token:
        raise RuntimeError("missing token, run strong-auth first")

    t0 = time.perf_counter()
    ctx_resp = agent.rsu_get("/context")
    ctx_resp.raise_for_status()
    context = ctx_resp.json()

    challenge = {
        "nonce": context["nonce"],
        "domain": context["domain"],
        "version": context["version"],
        "token_id": token["payload"]["token_id"],
        "event_id": token["payload"]["event_id"],
    }
    holder_signature = agent.tpm.sign(canonical_json(challenge))
    request_payload = {
        "token": token,
        "challenge": challenge,
        "holder_signature": holder_signature,
        "tpm_pub_pem": state["tpm_pub_pem"],
    }

    resp = agent.rsu_post("/fast-auth", request_payload)
    resp.raise_for_status()
    body = resp.json()

    result = {
        "ok": body.get("ok", False),
        "reason": body.get("reason", "ok"),
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
        "request_bytes": len(canonical_json(request_payload)),
        "response_bytes": len(canonical_json(body)),
    }
    agent.logger.append(result, "vehicle", agent.vehicle_id, "fast_auth.jsonl")
    return result
