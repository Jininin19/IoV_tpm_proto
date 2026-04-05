from __future__ import annotations

import argparse
import json
import statistics
import time
from datetime import datetime
from typing import Any

import requests

from config import HTTP_TIMEOUT, TA_URL
from crypto_utils import (
    build_revocation_tag,
    build_strong_auth_proof,
    build_trace_handle,
    canonical_json,
)
from vehicle_agent import VehicleAgent


def _now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _round_ms(value: float) -> float:
    return round(value * 1000, 3)


def _summary(values: list[float]) -> dict[str, float]:
    ordered = sorted(values)
    if not ordered:
        return {"avg": 0.0, "median": 0.0, "p95": 0.0, "min": 0.0, "max": 0.0, "stddev": 0.0}
    p95_index = max(0, min(len(ordered) - 1, int(len(ordered) * 0.95) - 1))
    return {
        "avg": round(statistics.mean(ordered), 3),
        "median": round(statistics.median(ordered), 3),
        "p95": round(ordered[p95_index], 3),
        "min": round(ordered[0], 3),
        "max": round(ordered[-1], 3),
        "stddev": round(statistics.pstdev(ordered), 3),
    }


def _post_fast_auth_with_existing_token(agent: VehicleAgent, token: dict[str, Any], tpm_pub_pem: str) -> dict[str, Any]:
    ctx_resp = agent.rsu_get("/context")
    ctx_resp.raise_for_status()
    context = ctx_resp.json()

    challenge = {
        "domain": context["domain"],
        "version": int(context["version"]),
        "nonce": context["nonce"],
        "token_id": token["payload"]["token_id"],
        "event_id": token["payload"]["event_id"],
    }
    holder_signature = agent.tpm.sign(canonical_json(challenge))
    request_body = {
        "token": token,
        "challenge": challenge,
        "holder_signature": holder_signature,
        "tpm_pub_pem": tpm_pub_pem,
        "profile": True,
    }

    t0 = time.perf_counter()
    resp = agent.rsu_post("/fast-auth", request_body)
    elapsed_ms = _round_ms(time.perf_counter() - t0)
    try:
        body = resp.json()
    except ValueError:
        body = {"reason": resp.text or "http-error"}

    return {
        "http_status": resp.status_code,
        "ok": resp.status_code < 400 and bool(body.get("ok")),
        "reason": body.get("reason", "ok"),
        "elapsed_ms": elapsed_ms,
        "context": context,
        "challenge": challenge,
        "request_bytes": len(canonical_json(request_body)),
        "response_bytes": len(resp.content or b""),
        "rsu_profile_ms": body.get("profile", {}),
    }


def _post_strong_auth_after_revoke(agent: VehicleAgent) -> dict[str, Any]:
    state = agent.load_state()
    credential = state.get("credential")
    secrets_state = state.get("member_secrets")
    if not credential or not secrets_state:
        raise RuntimeError("missing credential or member secrets, run register first")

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
    request_body = dict(request_core)
    request_body["profile"] = True

    t0 = time.perf_counter()
    resp = agent.rsu_post("/strong-auth", request_body)
    elapsed_ms = _round_ms(time.perf_counter() - t0)
    try:
        body = resp.json()
    except ValueError:
        body = {"reason": resp.text or "http-error"}

    return {
        "http_status": resp.status_code,
        "ok": resp.status_code < 400 and bool(body.get("ok")),
        "reason": body.get("reason", "ok"),
        "elapsed_ms": elapsed_ms,
        "context": context,
        "revocation_tag": revocation_tag,
        "trace_handle": trace_handle,
        "request_fields": list(request_body.keys()),
        "request_bytes": len(canonical_json(request_body)),
        "response_bytes": len(resp.content or b""),
        "rsu_profile_ms": body.get("profile", {}),
    }


def run_once(agent: VehicleAgent, event_id: str | None) -> dict[str, Any]:
    state = agent.load_state()
    effective_event_id = event_id or state.get("last_event_id")
    if not effective_event_id:
        raise RuntimeError("missing event_id, run strong-auth first or pass --event-id")

    token = state.get("token")
    tpm_pub_pem = state.get("tpm_pub_pem")
    if not token or not tpm_pub_pem:
        raise RuntimeError("missing token or tpm identity, run strong-auth first")

    before_resp = agent.rsu_get("/context")
    before_resp.raise_for_status()
    context_before = before_resp.json()

    t0 = time.perf_counter()
    revoke_resp = requests.post(
        f"{TA_URL}/trace-and-revoke",
        json={"event_id": effective_event_id},
        timeout=HTTP_TIMEOUT,
    )
    revoke_elapsed_ms = _round_ms(time.perf_counter() - t0)
    revoke_resp.raise_for_status()
    revoke_body = revoke_resp.json()

    after_resp = agent.rsu_get("/context")
    after_resp.raise_for_status()
    context_after = after_resp.json()

    fast_retry = _post_fast_auth_with_existing_token(agent, token, tpm_pub_pem)
    strong_retry = _post_strong_auth_after_revoke(agent)

    result = {
        "trace_ok": revoke_body.get("ok", False),
        "vehicle_id": agent.vehicle_id,
        "event_id": effective_event_id,
        "timing_ms": {
            "trace_and_revoke_rtt_ms": revoke_elapsed_ms,
            "fast_retry_ms": fast_retry["elapsed_ms"],
            "strong_retry_ms": strong_retry["elapsed_ms"],
        },
        "trace_result": {
            "member_id": revoke_body.get("member_id"),
            "trace_reference": revoke_body.get("trace_reference"),
            "member_public_key": revoke_body.get("member_public_key"),
            "revocation_tag": revoke_body.get("revocation_tag"),
            "new_version": revoke_body.get("version"),
        },
        "revocation_state": {
            "context_before": context_before,
            "context_after": context_after,
            "version_advanced": int(context_after["version"]) > int(context_before["version"]),
            "old_token_payload": token["payload"],
        },
        "post_revoke_fast_auth": fast_retry,
        "post_revoke_strong_auth": strong_retry,
    }
    return result


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "trace_and_revoke_rtt_ms": _summary([float(item["timing_ms"]["trace_and_revoke_rtt_ms"]) for item in results]),
        "fast_retry_ms": _summary([float(item["timing_ms"]["fast_retry_ms"]) for item in results]),
        "strong_retry_ms": _summary([float(item["timing_ms"]["strong_retry_ms"]) for item in results]),
    }


def print_report(results: list[dict[str, Any]]) -> None:
    latest = results[-1]
    print("\n========== 追踪撤销分步展示 ==========")
    print(f"时间：{_now_text()}")
    print(f"车辆节点：{latest['vehicle_id']}")
    print(f"测量轮数：{len(results)}")
    print(f"目标事件编号：{latest['event_id']}")
    print(f"追踪撤销结果：{'成功' if latest.get('trace_ok') else '失败'}")

    print("\nTA 解析得到的撤销结果：")
    print(json.dumps(latest["trace_result"], ensure_ascii=False, indent=2))

    print("\n撤销前后 RSU 上下文：")
    print(json.dumps(latest["revocation_state"]["context_before"], ensure_ascii=False, indent=2))
    print(json.dumps(latest["revocation_state"]["context_after"], ensure_ascii=False, indent=2))
    print(f"version_advanced: {latest['revocation_state']['version_advanced']}")

    print("\n旧票据信息：")
    old_token = latest["revocation_state"]["old_token_payload"]
    print(f"- token_id: {old_token['token_id']}")
    print(f"- event_id: {old_token['event_id']}")
    print(f"- domain: {old_token['domain']}")
    print(f"- version: {old_token['version']}")
    print(f"- expires_at: {old_token['expires_at']}")

    print("\n撤销后快速认证重试：")
    print(f"- 结果：{'成功' if latest['post_revoke_fast_auth']['ok'] else '失败'}")
    print(f"- 原因：{latest['post_revoke_fast_auth']['reason']}")
    print(f"- 提交 challenge：{json.dumps(latest['post_revoke_fast_auth']['challenge'], ensure_ascii=False)}")
    print(f"- RSU profile：{json.dumps(latest['post_revoke_fast_auth']['rsu_profile_ms'], ensure_ascii=False)}")

    print("\n撤销后强认证重试：")
    print(f"- 结果：{'成功' if latest['post_revoke_strong_auth']['ok'] else '失败'}")
    print(f"- 原因：{latest['post_revoke_strong_auth']['reason']}")
    print(f"- Revocation Tag：{latest['post_revoke_strong_auth']['revocation_tag']}")
    print(f"- Trace Handle：{json.dumps(latest['post_revoke_strong_auth']['trace_handle'], ensure_ascii=False)}")
    print(f"- 提交字段：{', '.join(latest['post_revoke_strong_auth']['request_fields'])}")
    print(f"- RSU profile：{json.dumps(latest['post_revoke_strong_auth']['rsu_profile_ms'], ensure_ascii=False)}")

    print("\n本次时延分解：")
    for key, value in latest["timing_ms"].items():
        print(f"- {key}: {value} ms")

    if len(results) > 1:
        print("\n多轮统计：")
        print(json.dumps(summarize(results), ensure_ascii=False, indent=2))

    print("\n详细结果 JSON：")
    if len(results) == 1:
        print(json.dumps(latest, ensure_ascii=False, indent=2))
    else:
        print(json.dumps({"runs": results, "summary": summarize(results)}, ensure_ascii=False, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="追踪撤销分步展示工具")
    parser.add_argument("--vehicle-id", default="veh-001")
    parser.add_argument("--event-id", default="")
    parser.add_argument("--runs", type=int, default=1)
    args = parser.parse_args()

    results = [
        run_once(VehicleAgent(args.vehicle_id), args.event_id or None)
        for _ in range(args.runs)
    ]
    print_report(results)


if __name__ == "__main__":
    main()
