from __future__ import annotations

import argparse
import json
import statistics
import time
from datetime import datetime
from typing import Any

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


def run_strong_once(agent: VehicleAgent) -> dict[str, Any]:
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

    signed_core = {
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
    request_body = dict(signed_core)
    request_body["profile"] = True
    request_body["proof_signature"] = agent.tpm.sign(canonical_json(signed_core))

    t0 = time.perf_counter()
    resp = agent.rsu_post("/strong-auth", request_body)
    rtt_ms = _round_ms(time.perf_counter() - t0)
    if resp.status_code >= 400:
        try:
            error_body = resp.json()
        except ValueError:
            error_body = {"reason": resp.text or "http-error"}
        raise RuntimeError(f"strong-auth failed: {error_body.get('reason', 'http-error')}")
    body = resp.json()

    state["token"] = body["token"]
    state["last_context"] = context
    state["last_event_id"] = body.get("event_id")
    agent.save_state(state)

    return {
        "request_bytes": len(canonical_json(request_body)),
        "response_bytes": len(canonical_json(body)),
        "rtt_ms": rtt_ms,
        "profile": body.get("profile", {}),
    }


def run_fast_once(agent: VehicleAgent) -> dict[str, Any]:
    state = agent.load_state()
    token = state.get("token")
    tpm_pub_pem = state.get("tpm_pub_pem")
    if not token or not tpm_pub_pem:
        raise RuntimeError("missing token or tpm identity, run strong-auth first")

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
    rtt_ms = _round_ms(time.perf_counter() - t0)
    if resp.status_code >= 400:
        try:
            error_body = resp.json()
        except ValueError:
            error_body = {"reason": resp.text or "http-error"}
        raise RuntimeError(f"fast-auth failed: {error_body.get('reason', 'http-error')}")
    body = resp.json()

    return {
        "request_bytes": len(canonical_json(request_body)),
        "response_bytes": len(canonical_json(body)),
        "rtt_ms": rtt_ms,
        "profile": body.get("profile", {}),
    }


def _repeat(fn, runs: int) -> list[dict[str, Any]]:
    return [fn() for _ in range(runs)]


def _collect_profile_summary(results: list[dict[str, Any]]) -> dict[str, Any]:
    if not results:
        return {}
    keys = sorted({key for item in results for key in item.get("profile", {}).keys()})
    summary: dict[str, Any] = {}
    for key in keys:
        values = [float(item["profile"][key]) for item in results if key in item.get("profile", {})]
        summary[key] = _summary(values)
    summary["request_rtt_ms"] = _summary([float(item["rtt_ms"]) for item in results])
    summary["request_bytes"] = _summary([float(item["request_bytes"]) for item in results])
    summary["response_bytes"] = _summary([float(item["response_bytes"]) for item in results])
    return summary


def print_report(result: dict[str, Any]) -> None:
    print("\n========== RSU 侧 Profiling ==========")
    print(f"时间：{result['time']}")
    print(f"车辆节点：{result['vehicle_id']}")
    print(f"测试轮次：{result['runs']}")

    print("\n强认证 RSU 侧指标：")
    for key, value in result["strong_auth_summary"].items():
        unit = "bytes" if "bytes" in key else "ms"
        print(
            f"- {key}: avg={value['avg']} {unit}, median={value['median']} {unit}, "
            f"p95={value['p95']} {unit}, min={value['min']} {unit}, max={value['max']} {unit}"
        )

    print("\n快速认证 RSU 侧指标：")
    for key, value in result["fast_auth_summary"].items():
        unit = "bytes" if "bytes" in key else "ms"
        print(
            f"- {key}: avg={value['avg']} {unit}, median={value['median']} {unit}, "
            f"p95={value['p95']} {unit}, min={value['min']} {unit}, max={value['max']} {unit}"
        )

    strong_total = result["strong_auth_summary"].get("total_ms", {}).get("avg", 0.0)
    fast_total = result["fast_auth_summary"].get("total_ms", {}).get("avg", 0.0)
    ratio = round(strong_total / fast_total, 3) if fast_total else 0.0
    print("\n对比：")
    print(f"- strong_auth_total_ms / fast_auth_total_ms = {ratio}")

    print("\n详细结果：")
    print(json.dumps(result, ensure_ascii=False, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="统计 RSU 侧强认证与快速认证的分步验证时间")
    parser.add_argument("--vehicle-id", default="veh-001")
    parser.add_argument("--runs", type=int, default=5)
    args = parser.parse_args()

    agent = VehicleAgent(args.vehicle_id)
    strong_results = _repeat(lambda: run_strong_once(agent), args.runs)
    fast_results = _repeat(lambda: run_fast_once(agent), args.runs)

    result = {
        "time": _now_text(),
        "vehicle_id": args.vehicle_id,
        "runs": args.runs,
        "strong_auth_summary": _collect_profile_summary(strong_results),
        "fast_auth_summary": _collect_profile_summary(fast_results),
        "strong_auth_runs": strong_results,
        "fast_auth_runs": fast_results,
    }
    print_report(result)


if __name__ == "__main__":
    main()
