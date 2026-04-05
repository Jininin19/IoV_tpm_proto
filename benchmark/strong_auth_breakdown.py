from __future__ import annotations

import argparse
import hashlib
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


def _sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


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
        "credential": credential,
        "domain": domain,
        "version": version,
        "nonce": context["nonce"],
        "tpm_pub_pem": state["tpm_pub_pem"],
        "revocation_tag": revocation_tag,
        "trace_handle": trace_handle,
        "proof": proof,
    }

    step_start = time.perf_counter()
    serialized_request = canonical_json(request_core)
    serialize_ms = _round_ms(time.perf_counter() - step_start)

    step_start = time.perf_counter()
    request_core["proof_signature"] = agent.tpm.sign(serialized_request)
    tpm_sign_ms = _round_ms(time.perf_counter() - step_start)

    request_payload = dict(request_core)
    request_payload["profile"] = True

    signed_request = canonical_json(request_payload)
    request_bytes = len(signed_request)

    step_start = time.perf_counter()
    resp = agent.rsu_post("/strong-auth", request_payload)
    response_rtt_ms = _round_ms(time.perf_counter() - step_start)
    response_bytes = len(resp.content or b"")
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

    rsu_profile = body.get("profile", {})
    rsu_total_ms = float(rsu_profile.get("total_ms", 0.0))
    auth_network_estimate_ms = round(max(response_rtt_ms - rsu_total_ms, 0.0), 3)

    breakdown = {
        "ok": body.get("ok", False),
        "event_id": body.get("event_id"),
        "vehicle_id": agent.vehicle_id,
        "version": version,
        "tpm_mode": state.get("tpm_mode"),
        "context": context,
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
        "artifacts": {
            "credential_summary": {
                "scheme": credential.get("scheme"),
                "issued_at": credential.get("issued_at"),
                "device_binding": credential.get("device_binding"),
                "commitment": credential.get("commitment"),
            },
            "tpm_public_key_sha256": _sha256_text(state["tpm_pub_pem"]),
            "revocation_tag": revocation_tag,
            "trace_handle": trace_handle,
            "proof": proof,
            "token_payload": body.get("token", {}).get("payload", {}),
        },
        "request_shape": {
            "fields": list(request_payload.keys()),
            "context_response_bytes": context_bytes,
            "request_bytes": request_bytes,
            "response_bytes": response_bytes,
        },
        "rsu_checks": {
            "credential_verified": bool(body.get("ok")),
            "strong_proof_verified": bool(body.get("ok")),
            "holder_signature_verified": bool(body.get("ok")),
            "token_issued": "token" in body,
            "event_logged": bool(body.get("event_id")),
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
        summary[key] = _summary(values)
    summary["request_bytes"] = _summary([float(item["request_shape"]["request_bytes"]) for item in results])
    summary["response_bytes"] = _summary([float(item["request_shape"]["response_bytes"]) for item in results])
    summary["context_response_bytes"] = _summary([float(item["request_shape"]["context_response_bytes"]) for item in results])
    return summary


def print_report(results: list[dict[str, Any]]) -> None:
    latest = results[-1]
    print("\n========== 强认证阶段分步展示 ==========")
    print(f"时间：{_now_text()}")
    print(f"车辆节点：{latest['vehicle_id']}")
    print(f"测量轮数：{len(results)}")
    print(f"TPM运行模式：{latest.get('tpm_mode')}")
    print(f"强认证结果：{'成功' if latest.get('ok') else '失败'}")
    print(f"事件编号：{latest.get('event_id')}")
    print(f"当前认证版本：{latest.get('version')}")

    print("\n本次认证上下文：")
    print(json.dumps(latest["context"], ensure_ascii=False, indent=2))

    print("\n生成的关键产物：")
    print(f"1. TPM 公钥摘要：{latest['artifacts']['tpm_public_key_sha256']}")
    print(f"2. Revocation Tag：{latest['artifacts']['revocation_tag']}")
    print(f"3. Trace Handle：{json.dumps(latest['artifacts']['trace_handle'], ensure_ascii=False)}")
    print(f"4. Proof Challenge：{latest['artifacts']['proof']['challenge']}")
    print(f"5. Credential Commitment：{latest['artifacts']['credential_summary']['commitment']}")

    print("\n提交给 RSU 的字段：")
    print(", ".join(latest["request_shape"]["fields"]))

    print("\nRSU 完成的验证：")
    for key, value in latest["rsu_checks"].items():
        print(f"- {key}: {'通过' if value else '失败'}")

    print("\nRSU 侧分步耗时：")
    for key, value in latest["rsu_profile_ms"].items():
        print(f"- {key}: {value} ms")

    print("\n认证后获得的票据：")
    print(json.dumps(latest["artifacts"]["token_payload"], ensure_ascii=False, indent=2))

    print("\n本次时延分解：")
    for key, value in latest["timing_ms"].items():
        print(f"- {key}: {value} ms")

    print("\n本次报文大小：")
    print(f"- context_response_bytes: {latest['request_shape']['context_response_bytes']} bytes")
    print(f"- request_bytes: {latest['request_shape']['request_bytes']} bytes")
    print(f"- response_bytes: {latest['request_shape']['response_bytes']} bytes")

    if len(results) > 1:
        print("\n多轮统计：")
        print(json.dumps(summarize(results), ensure_ascii=False, indent=2))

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
