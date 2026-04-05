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


def _safe_json(resp: Any) -> dict[str, Any]:
    try:
        return resp.json()
    except ValueError:
        return {"ok": False, "reason": resp.text or f"http-{resp.status_code}"}


def prepare_strong_auth_request(agent: VehicleAgent, context: dict[str, Any] | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    state = agent.load_state()
    credential = state.get("credential")
    secrets_state = state.get("member_secrets")
    if not credential or not secrets_state:
        raise RuntimeError("missing credential or member secrets, run register first")

    if context is None:
        ctx_resp = agent.rsu_get("/context")
        if ctx_resp.status_code >= 400:
            body = _safe_json(ctx_resp)
            raise RuntimeError(f"rsu-context-error: {body.get('reason', f'http-{ctx_resp.status_code}')}")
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
    return request_core, context


def submit_strong_auth_request(
    agent: VehicleAgent,
    request_core: dict[str, Any],
    *,
    context: dict[str, Any] | None = None,
    log_result: bool = True,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    resp = agent.rsu_post("/strong-auth", request_core)
    body = _safe_json(resp)
    ok = resp.status_code < 400 and bool(body.get("ok", False))

    state = agent.load_state()
    if ok:
        state["token"] = body["token"]
        if context is not None:
            state["last_context"] = context
        state["last_event_id"] = body.get("event_id")
        state["last_auth_cycle"] = body.get("auth_cycle")
        agent.save_state(state)

    result = {
        "ok": ok,
        "reason": body.get("reason", "ok" if ok else f"http-{resp.status_code}"),
        "http_status": resp.status_code,
        "elapsed_ms": round((time.perf_counter() - t0) * 1000, 3),
        "request_bytes": len(canonical_json(request_core)),
        "response_bytes": len(canonical_json(body)),
        "event_id": body.get("event_id"),
        "version": request_core.get("version"),
        "auth_cycle": body.get("auth_cycle") or body.get("token", {}).get("payload", {}).get("auth_cycle"),
    }
    if log_result:
        agent.logger.append(result, "vehicle", agent.vehicle_id, "strong_auth.jsonl")
    return result


def execute_strong_auth(agent: VehicleAgent) -> dict[str, Any]:
    request_core, context = prepare_strong_auth_request(agent)
    return submit_strong_auth_request(agent, request_core, context=context)
