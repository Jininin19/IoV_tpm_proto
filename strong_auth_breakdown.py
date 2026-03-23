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


def run_once(agent: VehicleAgent) -> dict[str, Any]:
    state = agent.load_state()
    credential = state.get("credential")
    secrets_state = state.get("member_secrets")
    if not credential or not secrets_state:
        raise RuntimeError("缺少成员凭证或成员秘密，请先执行 register")

    total_start = time.perf_counter()

    step_start = time.perf_counter()
    ctx_resp = agent.rsu_get("/context")
    ctx_resp.raise_for_status()
    context = ctx_resp.json()
    context_rtt_ms = _round_ms(time.perf_counter() - step_start)
    context_bytes = len(ctx_resp.content or b"")

    domain = context["domain"]
    version = int(context["version"])

    step_start = time.perf_counter()
    revocation_tag = build_revocation_tag(version, domain, int(secrets_state["k_secret"]))
    revocation_tag_ms = _round_ms(time.perf_counter() - step_start)

    step_start = time.perf_counter()
    trace_handle = build_trace_handle(int(secrets_state["f_secret"]))
    trace_handle_ms = _round_ms(time.perf_counter() - step_start)

    step_start = time.perf_counter()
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
    nizk_generation_ms = _round_ms(time.perf_counter() - step_start)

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
        "profile": True,
    }

    step_start = time.perf_counter()
    serialized_request = canonical_json(request_core)
    serialize_ms = _round_ms(time.perf_counter() - step_start)

    step_start = time.perf_counter()
    request_core["proof_signature"] = agent.tpm.sign(serialized_request)
    tpm_sign_ms = _round_ms(time.perf_counter() - step_start)

    signed_request = canonical_json(request_core)
    request_bytes = len(signed_request)

    step_start = time.perf_counter()
    resp = agent.rsu_post("/strong-auth", request_core)
    response_rtt_ms = _round_ms(time.perf_counter() - step_start)
    response_bytes = len(resp.content or b"")
    resp.raise_for_status()
    body = resp.json()

    state["token"] = body["token"]
    state["last_context"] = context
    state["last_event_id"] = body.get("event_id")
    agent.save_state(state)

    rsu_profile = body.get("profile", {})
    rsu_total_ms = float(rsu_profile.get("total_ms", 0.0))
    auth_network_estimate_ms = round(max(response_rtt_ms - rsu_total_ms, 0.0), 3)

    breakdown = {
        "ok": body.get("ok", False),
        "event_id": body.get("event_id"),
        "vehicle_id": agent.vehicle_id,
        "version": version,
        "tpm_mode": state.get("tpm_mode"),
        "timing_ms": {
            "context_request_rtt_ms": context_rtt_ms,
            "revocation_tag_generation_ms": revocation_tag_ms,
            "trace_handle_generation_ms": trace_handle_ms,
            "nizk_generation_ms": nizk_generation_ms,
            "request_serialization_ms": serialize_ms,
            "tpm_signature_ms": tpm_sign_ms,
            "strong_auth_request_rtt_ms": response_rtt_ms,
            "rsu_verification_total_ms": rsu_total_ms,
            "network_transmission_estimate_ms": auth_network_estimate_ms,
            "total_client_observed_ms": _round_ms(time.perf_counter() - total_start),
        },
        "message_bytes": {
            "context_response_bytes": context_bytes,
            "strong_auth_request_bytes": request_bytes,
            "strong_auth_response_bytes": response_bytes,
        },
        "rsu_profile_ms": rsu_profile,
    }
    return breakdown


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    keys = [
        "context_request_rtt_ms",
        "revocation_tag_generation_ms",
        "trace_handle_generation_ms",
        "nizk_generation_ms",
        "request_serialization_ms",
        "tpm_signature_ms",
        "strong_auth_request_rtt_ms",
        "rsu_verification_total_ms",
        "network_transmission_estimate_ms",
        "total_client_observed_ms",
    ]
    summary = {}
    for key in keys:
        values = [float(item["timing_ms"][key]) for item in results]
        summary[key] = {
            "avg": round(statistics.mean(values), 3),
            "min": round(min(values), 3),
            "max": round(max(values), 3),
        }
    return summary


def print_report(results: list[dict[str, Any]]) -> None:
    print("\n========== 强认证分步性能分析 ==========")
    print(f"时间：{_now_text()}")
    print(f"测量轮数：{len(results)}")
    latest = results[-1]
    print(f"车辆节点：{latest['vehicle_id']}")
    print(f"TPM运行模式：{latest.get('tpm_mode')}")
    print(f"最近一次事件编号：{latest.get('event_id')}")

    latest_timing = latest["timing_ms"]
    latest_bytes = latest["message_bytes"]

    print("\n本次测量分解：")
    print(f"1. 获取上下文 RTT：{latest_timing['context_request_rtt_ms']} ms")
    print(f"2. 撤销标签生成：{latest_timing['revocation_tag_generation_ms']} ms")
    print(f"3. 追踪句柄生成：{latest_timing['trace_handle_generation_ms']} ms")
    print(f"4. NIZK 生成：{latest_timing['nizk_generation_ms']} ms")
    print(f"5. 请求序列化：{latest_timing['request_serialization_ms']} ms")
    print(f"6. TPM 签名：{latest_timing['tpm_signature_ms']} ms")
    print(f"7. 强认证请求往返 RTT：{latest_timing['strong_auth_request_rtt_ms']} ms")
    print(f"8. RSU 侧验证总耗时：{latest_timing['rsu_verification_total_ms']} ms")
    print(f"9. 估算网络传输耗时：{latest_timing['network_transmission_estimate_ms']} ms")
    print(f"10. 客户端观察到的总耗时：{latest_timing['total_client_observed_ms']} ms")

    print("\n本次报文大小：")
    print(f"1. 上下文响应大小：{latest_bytes['context_response_bytes']} 字节")
    print(f"2. 强认证请求大小：{latest_bytes['strong_auth_request_bytes']} 字节")
    print(f"3. 强认证响应大小：{latest_bytes['strong_auth_response_bytes']} 字节")

    print("\nRSU 侧分解：")
    for key, value in latest["rsu_profile_ms"].items():
        print(f"- {key}: {value} ms")

    if len(results) > 1:
        print("\n多轮统计（平均值/最小值/最大值）：")
        for key, stats in summarize(results).items():
            print(f"- {key}: avg={stats['avg']} ms, min={stats['min']} ms, max={stats['max']} ms")

    print("\n详细结果 JSON：")
    if len(results) == 1:
        print(json.dumps(results[0], ensure_ascii=False, indent=2))
    else:
        print(json.dumps({"runs": results, "summary": summarize(results)}, ensure_ascii=False, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="强认证分步性能分析工具")
    parser.add_argument("--vehicle-id", default="veh-001")
    parser.add_argument("--runs", type=int, default=1)
    args = parser.parse_args()

    agent = VehicleAgent(args.vehicle_id)
    results = [run_once(agent) for _ in range(args.runs)]
    print_report(results)


if __name__ == "__main__":
    main()
