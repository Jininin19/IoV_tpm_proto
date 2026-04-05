from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import time
from datetime import datetime
from typing import Any

from crypto_utils import canonical_json, verify_token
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
    token = state.get("token")
    tpm_pub_pem = state.get("tpm_pub_pem")
    if not token or not tpm_pub_pem:
        raise RuntimeError("missing token or tpm identity, run strong-auth first")

    total_start = time.perf_counter()

    step_start = time.perf_counter()
    token_ok, token_reason = verify_token(token, tpm_pub_pem)
    local_token_verify_ms = _round_ms(time.perf_counter() - step_start)

    step_start = time.perf_counter()
    ctx_resp = agent.rsu_get("/context")
    ctx_resp.raise_for_status()
    context = ctx_resp.json()
    context_rtt_ms = _round_ms(time.perf_counter() - step_start)
    context_bytes = len(ctx_resp.content or b"")

    challenge = {
        "domain": context["domain"],
        "version": int(context["version"]),
        "nonce": context["nonce"],
        "token_id": token["payload"]["token_id"],
        "event_id": token["payload"]["event_id"],
    }

    step_start = time.perf_counter()
    challenge_bytes = len(canonical_json(challenge))
    challenge_build_ms = _round_ms(time.perf_counter() - step_start)

    step_start = time.perf_counter()
    holder_signature = agent.tpm.sign(canonical_json(challenge))
    holder_sign_ms = _round_ms(time.perf_counter() - step_start)

    request_body = {
        "token": token,
        "challenge": challenge,
        "holder_signature": holder_signature,
        "tpm_pub_pem": tpm_pub_pem,
        "profile": True,
    }
    request_bytes = len(canonical_json(request_body))

    step_start = time.perf_counter()
    resp = agent.rsu_post("/fast-auth", request_body)
    request_rtt_ms = _round_ms(time.perf_counter() - step_start)
    response_bytes = len(resp.content or b"")
    if resp.status_code >= 400:
        try:
            error_body = resp.json()
        except ValueError:
            error_body = {"reason": resp.text or "http-error"}
        raise RuntimeError(f"fast-auth failed: {error_body.get('reason', 'http-error')}")
    body = resp.json()

    result = {
        "ok": body.get("ok", False),
        "reason": body.get("reason"),
        "vehicle_id": agent.vehicle_id,
        "tpm_mode": state.get("tpm_mode"),
        "timing_ms": {
            "local_token_verify_ms": local_token_verify_ms,
            "context_request_rtt_ms": context_rtt_ms,
            "challenge_build_ms": challenge_build_ms,
            "holder_signature_ms": holder_sign_ms,
            "fast_auth_request_rtt_ms": request_rtt_ms,
            "total_client_observed_ms": _round_ms(time.perf_counter() - total_start),
        },
        "artifacts": {
            "token_payload": token["payload"],
            "token_signature": token["sig"],
            "tpm_public_key_sha256": _sha256_text(tpm_pub_pem),
            "challenge": challenge,
        },
        "request_shape": {
            "fields": list(request_body.keys()),
            "omitted_full_membership_fields": ["credential", "proof", "trace_handle", "revocation_tag"],
            "challenge_bytes": challenge_bytes,
            "request_bytes": request_bytes,
            "response_bytes": response_bytes,
            "context_response_bytes": context_bytes,
        },
        "validation_results": {
            "local_token_valid_before_send": token_ok,
            "local_token_reason": token_reason,
            "rsu_token_verify_passed": bool(body.get("ok")),
            "rsu_domain_match_checked": bool(body.get("ok")),
            "rsu_version_match_checked": bool(body.get("ok")),
            "rsu_token_id_match_checked": bool(body.get("ok")),
            "rsu_event_id_match_checked": bool(body.get("ok")),
            "rsu_holder_signature_verified": bool(body.get("ok")),
        },
        "rsu_profile_ms": body.get("profile", {}),
    }
    return result


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    keys = [
        "local_token_verify_ms",
        "context_request_rtt_ms",
        "challenge_build_ms",
        "holder_signature_ms",
        "fast_auth_request_rtt_ms",
        "total_client_observed_ms",
    ]
    summary: dict[str, Any] = {}
    for key in keys:
        summary[key] = _summary([float(item["timing_ms"][key]) for item in results])
    for key in ("request_bytes", "response_bytes", "context_response_bytes"):
        summary[key] = _summary([float(item["request_shape"][key]) for item in results])
    return summary


def print_report(results: list[dict[str, Any]]) -> None:
    latest = results[-1]
    token_payload = latest["artifacts"]["token_payload"]
    print("\n========== 快速认证分步展示 ==========")
    print(f"时间：{_now_text()}")
    print(f"车辆节点：{latest['vehicle_id']}")
    print(f"测量轮数：{len(results)}")
    print(f"TPM运行模式：{latest.get('tpm_mode')}")
    print(f"快速认证结果：{'成功' if latest.get('ok') else '失败'}")
    print(f"票据本地预检查结果：{'通过' if latest['validation_results']['local_token_valid_before_send'] else '失败'}")

    print("\n本次认证上下文：")
    print(json.dumps(latest["artifacts"]["challenge"], ensure_ascii=False, indent=2))

    print("\n快速认证输入票据：")
    print(f"1. token_id：{token_payload['token_id']}")
    print(f"2. event_id：{token_payload['event_id']}")
    print(f"3. domain：{token_payload['domain']}")
    print(f"4. version：{token_payload['version']}")
    print(f"5. issued_at：{token_payload['issued_at']}")
    print(f"6. expires_at：{token_payload['expires_at']}")
    print(f"7. holder_binding：{token_payload['holder_binding']}")
    print(f"8. TPM 公钥摘要：{latest['artifacts']['tpm_public_key_sha256']}")

    print("\n提交给 RSU 的字段：")
    print(", ".join(latest["request_shape"]["fields"]))
    print(f"未提交的完整成员资格字段：{', '.join(latest['request_shape']['omitted_full_membership_fields'])}")

    print("\nRSU 完成的验证：")
    for key, value in latest["validation_results"].items():
        text = "通过" if value is True else ("失败" if value is False else str(value))
        print(f"- {key}: {text}")

    print("\nRSU 侧分步耗时：")
    for key, value in latest["rsu_profile_ms"].items():
        print(f"- {key}: {value} ms")

    print("\n本次时延分解：")
    for key, value in latest["timing_ms"].items():
        print(f"- {key}: {value} ms")

    print("\n本次报文大小：")
    print(f"- challenge_bytes: {latest['request_shape']['challenge_bytes']} bytes")
    print(f"- request_bytes: {latest['request_shape']['request_bytes']} bytes")
    print(f"- response_bytes: {latest['request_shape']['response_bytes']} bytes")
    print(f"- context_response_bytes: {latest['request_shape']['context_response_bytes']} bytes")

    if len(results) > 1:
        print("\n多轮统计：")
        print(json.dumps(summarize(results), ensure_ascii=False, indent=2))

    print("\n详细结果 JSON：")
    if len(results) == 1:
        print(json.dumps(latest, ensure_ascii=False, indent=2))
    else:
        print(json.dumps({"runs": results, "summary": summarize(results)}, ensure_ascii=False, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="快速认证分步展示工具")
    parser.add_argument("--vehicle-id", default="veh-001")
    parser.add_argument("--runs", type=int, default=1)
    args = parser.parse_args()

    results = [run_once(VehicleAgent(args.vehicle_id)) for _ in range(args.runs)]
    print_report(results)


if __name__ == "__main__":
    main()
