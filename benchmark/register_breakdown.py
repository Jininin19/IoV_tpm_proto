from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import time
from datetime import datetime
from typing import Any

import requests

from config import ISSUER_URL
from crypto_utils import (
    build_member_public_key,
    build_member_commitment,
    build_revocation_trapdoor,
    canonical_json,
    prove_member_commitment,
)
from register_protocol import _ensure_member_secrets
from state_store import now_iso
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
    state_before = agent.load_state()
    total_start = time.perf_counter()

    step_start = time.perf_counter()
    tpm_pub_pem = agent.ensure_identity()
    tpm_identity_ms = _round_ms(time.perf_counter() - step_start)

    state = agent.load_state()
    step_start = time.perf_counter()
    secrets_state = _ensure_member_secrets(state, tpm_pub_pem)
    secret_prepare_ms = _round_ms(time.perf_counter() - step_start)

    step_start = time.perf_counter()
    commitment = build_member_commitment(
        int(secrets_state["f_secret"]),
        int(secrets_state["k_secret"]),
        int(secrets_state["blind_r"]),
        int(secrets_state["device_binding"]),
    )
    commitment_ms = _round_ms(time.perf_counter() - step_start)

    step_start = time.perf_counter()
    commitment_proof = prove_member_commitment(
        commitment,
        int(secrets_state["f_secret"]),
        int(secrets_state["k_secret"]),
        int(secrets_state["blind_r"]),
        int(secrets_state["device_binding"]),
    )
    proof_ms = _round_ms(time.perf_counter() - step_start)

    step_start = time.perf_counter()
    revocation_trapdoor = build_revocation_trapdoor(int(secrets_state["k_secret"]))
    trapdoor_ms = _round_ms(time.perf_counter() - step_start)

    request_payload = {
        "tpm_pub_pem": tpm_pub_pem,
        "register_time": now_iso(),
        "member_public_key": secrets_state["member_public_key"],
        "trace_reference": secrets_state["trace_reference"],
        "commitment": commitment,
        "commitment_proof": commitment_proof,
        "revocation_trapdoor": revocation_trapdoor,
    }

    step_start = time.perf_counter()
    request_bytes_before_sign = len(canonical_json(request_payload))
    serialize_ms = _round_ms(time.perf_counter() - step_start)

    step_start = time.perf_counter()
    request_payload["binding_signature"] = agent.tpm.sign(canonical_json(request_payload))
    tpm_sign_ms = _round_ms(time.perf_counter() - step_start)

    request_bytes = len(canonical_json(request_payload))

    step_start = time.perf_counter()
    resp = agent.issuer_post("/register", request_payload)
    request_rtt_ms = _round_ms(time.perf_counter() - step_start)
    response_bytes = len(resp.content or b"")
    if resp.status_code >= 400:
        try:
            error_body = resp.json()
        except ValueError:
            error_body = {"reason": resp.text or "http-error"}
        raise RuntimeError(f"register failed: {error_body.get('reason', 'http-error')}")
    body = resp.json()

    state["credential"] = body["credential"]
    state["member_id"] = body["member_id"]
    state["trace_reference"] = secrets_state["trace_reference"]
    agent.save_state(state)

    step_start = time.perf_counter()
    resolve_resp = requests.get(
        f"{ISSUER_URL}/member/resolve/{secrets_state['trace_reference']}",
        timeout=10,
    )
    resolve_rtt_ms = _round_ms(time.perf_counter() - step_start)
    resolve_resp.raise_for_status()
    resolve_body = resolve_resp.json()
    resolved_member = resolve_body.get("member", {})

    result = {
        "ok": body.get("ok", False),
        "vehicle_id": agent.vehicle_id,
        "member_id": body.get("member_id"),
        "tpm_mode": state.get("tpm_mode"),
        "timing_ms": {
            "tpm_identity_prepare_ms": tpm_identity_ms,
            "member_secret_prepare_ms": secret_prepare_ms,
            "commitment_build_ms": commitment_ms,
            "commitment_proof_ms": proof_ms,
            "revocation_trapdoor_build_ms": trapdoor_ms,
            "request_serialize_before_sign_ms": serialize_ms,
            "binding_signature_ms": tpm_sign_ms,
            "register_request_rtt_ms": request_rtt_ms,
            "issuer_resolve_rtt_ms": resolve_rtt_ms,
            "total_client_observed_ms": _round_ms(time.perf_counter() - total_start),
        },
        "artifacts": {
            "tpm_public_key_sha256": _sha256_text(tpm_pub_pem),
            "member_public_key": secrets_state["member_public_key"],
            "trace_reference": secrets_state["trace_reference"],
            "device_binding": int(secrets_state["device_binding"]),
            "commitment": commitment,
            "commitment_proof": commitment_proof,
            "revocation_trapdoor": revocation_trapdoor,
            "credential_summary": {
                "scheme": body["credential"].get("scheme"),
                "issued_at": body["credential"].get("issued_at"),
                "device_binding": body["credential"].get("device_binding"),
                "commitment": body["credential"].get("commitment"),
            },
        },
        "request_shape": {
            "fields": list(request_payload.keys()),
            "request_bytes_before_sign": request_bytes_before_sign,
            "request_bytes": request_bytes,
            "response_bytes": response_bytes,
        },
        "issuer_checks": {
            "binding_signature_verified": bool(body.get("ok")),
            "commitment_proof_verified": bool(body.get("ok")),
            "credential_issued": "credential" in body,
            "member_registry_resolved": bool(resolve_body.get("ok")),
        },
        "state_changes": {
            "credential_was_present_before": "credential" in state_before,
            "credential_present_after": "credential" in state,
            "member_id_present_after": "member_id" in state,
            "trace_reference_present_after": "trace_reference" in state,
        },
        "resolved_member": {
            "member_id": resolved_member.get("member_id"),
            "member_public_key": resolved_member.get("member_public_key"),
            "trace_reference": resolved_member.get("trace_reference"),
            "registered_at": resolved_member.get("registered_at"),
        },
    }
    return result


def summarize(results: list[dict[str, Any]]) -> dict[str, Any]:
    keys = [
        "tpm_identity_prepare_ms",
        "member_secret_prepare_ms",
        "commitment_build_ms",
        "commitment_proof_ms",
        "revocation_trapdoor_build_ms",
        "request_serialize_before_sign_ms",
        "binding_signature_ms",
        "register_request_rtt_ms",
        "issuer_resolve_rtt_ms",
        "total_client_observed_ms",
    ]
    summary: dict[str, Any] = {}
    for key in keys:
        summary[key] = _summary([float(item["timing_ms"][key]) for item in results])
    summary["request_bytes"] = _summary([float(item["request_shape"]["request_bytes"]) for item in results])
    summary["response_bytes"] = _summary([float(item["request_shape"]["response_bytes"]) for item in results])
    return summary


def print_report(results: list[dict[str, Any]]) -> None:
    latest = results[-1]
    print("\n========== 注册阶段分步展示 ==========")
    print(f"时间：{_now_text()}")
    print(f"车辆节点：{latest['vehicle_id']}")
    print(f"测量轮数：{len(results)}")
    print(f"TPM运行模式：{latest.get('tpm_mode')}")
    print(f"注册结果：{'成功' if latest.get('ok') else '失败'}")
    print(f"成员编号：{latest.get('member_id')}")

    print("\n生成的关键产物：")
    print(f"1. TPM 公钥摘要：{latest['artifacts']['tpm_public_key_sha256']}")
    print(f"2. 成员身份公钥：{json.dumps(latest['artifacts']['member_public_key'], ensure_ascii=False)}")
    print(f"3. Trace Reference：{latest['artifacts']['trace_reference']}")
    print(f"4. Device Binding：{latest['artifacts']['device_binding']}")
    print(f"5. Commitment：{latest['artifacts']['commitment']}")
    print(f"6. Commitment Proof Challenge：{latest['artifacts']['commitment_proof']['challenge']}")
    print(f"7. Revocation Trapdoor：{json.dumps(latest['artifacts']['revocation_trapdoor'], ensure_ascii=False)}")

    print("\n提交给 Issuer 的字段：")
    print(", ".join(latest["request_shape"]["fields"]))

    print("\nIssuer 侧完成的验证：")
    for key, value in latest["issuer_checks"].items():
        print(f"- {key}: {'通过' if value else '失败'}")

    print("\n注册后持久化结果：")
    for key, value in latest["state_changes"].items():
        print(f"- {key}: {value}")

    print("\n本次时延分解：")
    for key, value in latest["timing_ms"].items():
        print(f"- {key}: {value} ms")

    print("\n本次报文大小：")
    print(f"- request_bytes_before_sign: {latest['request_shape']['request_bytes_before_sign']} bytes")
    print(f"- request_bytes: {latest['request_shape']['request_bytes']} bytes")
    print(f"- response_bytes: {latest['request_shape']['response_bytes']} bytes")

    print("\nIssuer 注册记录核验：")
    print(json.dumps(latest["resolved_member"], ensure_ascii=False, indent=2))

    if len(results) > 1:
        print("\n多轮统计：")
        print(json.dumps(summarize(results), ensure_ascii=False, indent=2))

    print("\n详细结果 JSON：")
    if len(results) == 1:
        print(json.dumps(latest, ensure_ascii=False, indent=2))
    else:
        print(json.dumps({"runs": results, "summary": summarize(results)}, ensure_ascii=False, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="注册阶段分步展示工具")
    parser.add_argument("--vehicle-id", default="veh-001")
    parser.add_argument("--runs", type=int, default=1)
    args = parser.parse_args()

    results = [run_once(VehicleAgent(args.vehicle_id)) for _ in range(args.runs)]
    print_report(results)


if __name__ == "__main__":
    main()
