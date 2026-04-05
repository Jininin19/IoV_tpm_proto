from __future__ import annotations

import time
from typing import Any

from crypto_utils import canonical_json
from vehicle_agent import VehicleAgent


def _safe_json(resp: Any) -> dict[str, Any]:
    try:
        return resp.json()
    except ValueError:
        return {"ok": False, "reason": resp.text or f"http-{resp.status_code}"}


def prepare_fast_auth_request(
    agent: VehicleAgent,
    context: dict[str, Any] | None = None,
    token_override: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    state = agent.load_state()
    token = token_override or state.get("token")
    if not token:
        raise RuntimeError("missing token, run strong-auth first")

    if context is None:
        ctx_resp = agent.rsu_get("/context")
        if ctx_resp.status_code >= 400:
            body = _safe_json(ctx_resp)
            raise RuntimeError(f"rsu-context-error: {body.get('reason', f'http-{ctx_resp.status_code}')}")
        context = ctx_resp.json()

    payload = token["payload"]
    challenge = {
        "nonce": context["nonce"],
        "domain": context["domain"],
        "version": payload["version"],
        "auth_cycle": payload["auth_cycle"],
        "token_id": payload["token_id"],
        "event_id": payload["event_id"],
    }
    holder_signature = agent.tpm.sign(canonical_json(challenge))
    request_payload = {
        "token": token,
        "challenge": challenge,
        "holder_signature": holder_signature,
        "tpm_pub_pem": state["tpm_pub_pem"],
    }
    return request_payload, context


def submit_fast_auth_request(
    agent: VehicleAgent,
    request_payload: dict[str, Any],
    *,
    log_result: bool = True,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    resp = agent.rsu_post("/fast-auth", request_payload)
    body = _safe_json(resp)
    ok = resp.status_code < 400 and bool(body.get("ok", False))

    result = {
        "ok": ok,
        "reason": body.get("reason", "ok" if ok else f"http-{resp.status_code}"),
        "http_status": resp.status_code,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
        "request_bytes": len(canonical_json(request_payload)),
        "response_bytes": len(canonical_json(body)),
        "auth_cycle": request_payload.get("challenge", {}).get("auth_cycle"),
        "token_auth_cycle": request_payload.get("token", {}).get("payload", {}).get("auth_cycle"),
    }
    if log_result:
        agent.logger.append(result, "vehicle", agent.vehicle_id, "fast_auth.jsonl")
    return result


def execute_fast_auth(agent: VehicleAgent) -> dict[str, Any]:
    request_payload, _context = prepare_fast_auth_request(agent)
    return submit_fast_auth_request(agent, request_payload)
