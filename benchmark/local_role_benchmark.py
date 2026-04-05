from __future__ import annotations

import argparse
import hashlib
import json
import statistics
import time
import uuid
from datetime import datetime
from typing import Any, Callable

from config import DEFAULT_DOMAIN, DEFAULT_REVOCATION_VERSION
from crypto_utils import (
    build_revocation_tag,
    build_strong_auth_proof,
    build_trace_handle,
    issue_token,
    sha256_hex,
    verify_member_credential,
    verify_rsa_signature,
    verify_strong_auth_proof,
    verify_token,
)
from state_store import JsonStore
from vehicle_agent import VehicleAgent


def _now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _summary(values: list[float]) -> dict[str, float | int]:
    ordered = sorted(values)
    if not ordered:
        return {"avg": 0.0, "median": 0.0, "p95": 0.0, "min": 0.0, "max": 0.0, "stddev": 0.0, "runs": 0}
    p95_index = max(0, min(len(ordered) - 1, int(len(ordered) * 0.95) - 1))
    return {
        "avg": round(statistics.mean(ordered), 3),
        "median": round(statistics.median(ordered), 3),
        "p95": round(ordered[p95_index], 3),
        "min": round(ordered[0], 3),
        "max": round(ordered[-1], 3),
        "stddev": round(statistics.pstdev(ordered), 3),
        "runs": len(ordered),
    }


def _repeat(runs: int, fn: Callable[[], dict[str, float]]) -> list[dict[str, float]]:
    return [fn() for _ in range(runs)]


def _local_revocation_context() -> dict[str, Any]:
    store = JsonStore()
    rev = store.load("rsu", "revocation_list.json", default=None)
    if not rev:
        rev = {"version": DEFAULT_REVOCATION_VERSION, "revoked_tags": []}
    return {
        "domain": DEFAULT_DOMAIN,
        "version": int(rev["version"]),
        "revoked_tags": {int(item) for item in rev.get("revoked_tags", [])},
        "nonce": uuid.uuid4().hex,
    }


def _strong_message_bytes(
    vehicle_id: str,
    domain: str,
    version: int,
    nonce: str,
    tpm_pub_pem: str,
    revocation_tag: int,
    trace_handle: dict[str, int],
    proof: dict[str, Any],
) -> bytes:
    digest = sha256_hex(
        "strong-auth-local",
        vehicle_id,
        domain,
        version,
        nonce,
        tpm_pub_pem,
        revocation_tag,
        trace_handle,
        proof,
    )
    return digest.encode("utf-8")


def _fast_message_bytes(challenge: dict[str, Any]) -> bytes:
    digest = sha256_hex("fast-auth-local", challenge)
    return digest.encode("utf-8")


def _prepare_state(agent: VehicleAgent) -> tuple[dict[str, Any], dict[str, Any], dict[str, Any]]:
    state = agent.load_state()
    credential = state.get("credential")
    secrets_state = state.get("member_secrets")
    tpm_pub_pem = state.get("tpm_pub_pem")
    if not credential or not secrets_state or not tpm_pub_pem:
        raise RuntimeError("missing credential/member secrets/tpm identity, run register first")
    return state, credential, secrets_state


def run_strong_once(agent: VehicleAgent) -> dict[str, float]:
    state, credential, secrets_state = _prepare_state(agent)
    context = _local_revocation_context()

    t0 = time.perf_counter()
    trace_handle = build_trace_handle(int(secrets_state["f_secret"]))
    revocation_tag = build_revocation_tag(context["version"], context["domain"], int(secrets_state["k_secret"]))
    proof = build_strong_auth_proof(
        credential=credential,
        domain=context["domain"],
        version=context["version"],
        nonce=context["nonce"],
        f_secret=int(secrets_state["f_secret"]),
        k_secret=int(secrets_state["k_secret"]),
        blind_r=int(secrets_state["blind_r"]),
        trace_handle=trace_handle,
        revocation_tag=revocation_tag,
    )
    message = _strong_message_bytes(
        agent.vehicle_id,
        context["domain"],
        context["version"],
        context["nonce"],
        state["tpm_pub_pem"],
        revocation_tag,
        trace_handle,
        proof,
    )
    proof_signature = agent.tpm.sign(message)
    vehicle_ms = round((time.perf_counter() - t0) * 1000, 3)

    t1 = time.perf_counter()
    if context["version"] != context["version"]:
        raise RuntimeError("unexpected local version mismatch")
    if revocation_tag in context["revoked_tags"]:
        raise RuntimeError("vehicle has been locally revoked")
    if not verify_member_credential(credential):
        raise RuntimeError("invalid local credential")
    if not verify_strong_auth_proof(
        credential=credential,
        domain=context["domain"],
        version=context["version"],
        nonce=context["nonce"],
        tpm_pub_pem=state["tpm_pub_pem"],
        revocation_tag=revocation_tag,
        trace_handle=trace_handle,
        proof=proof,
    ):
        raise RuntimeError("invalid local strong-auth proof")
    if not verify_rsa_signature(state["tpm_pub_pem"], message, proof_signature):
        raise RuntimeError("invalid local strong-auth signature")
    issue_token(
        domain=context["domain"],
        version=context["version"],
        tpm_pub_pem=state["tpm_pub_pem"],
        event_id=f"evt-local-{uuid.uuid4().hex[:12]}",
    )
    rsu_ms = round((time.perf_counter() - t1) * 1000, 3)
    return {"veh_strong_ms": vehicle_ms, "rsu_strong_ms": rsu_ms}


def run_fast_once(agent: VehicleAgent) -> dict[str, float]:
    state, _, _ = _prepare_state(agent)
    context = _local_revocation_context()
    token = issue_token(
        domain=context["domain"],
        version=context["version"],
        tpm_pub_pem=state["tpm_pub_pem"],
        event_id=f"evt-local-fast-{uuid.uuid4().hex[:12]}",
    )

    t0 = time.perf_counter()
    challenge = {
        "domain": context["domain"],
        "version": context["version"],
        "nonce": context["nonce"],
        "token_id": token["payload"]["token_id"],
        "event_id": token["payload"]["event_id"],
    }
    message = _fast_message_bytes(challenge)
    holder_signature = agent.tpm.sign(message)
    vehicle_ms = round((time.perf_counter() - t0) * 1000, 3)

    t1 = time.perf_counter()
    ok, reason = verify_token(token, state["tpm_pub_pem"])
    if not ok:
        raise RuntimeError(f"invalid local token: {reason}")
    payload = token["payload"]
    if payload["domain"] != challenge["domain"]:
        raise RuntimeError("local fast-auth domain mismatch")
    if int(payload["version"]) != int(challenge["version"]):
        raise RuntimeError("local fast-auth version mismatch")
    if payload["token_id"] != challenge["token_id"]:
        raise RuntimeError("local fast-auth token id mismatch")
    if payload["event_id"] != challenge["event_id"]:
        raise RuntimeError("local fast-auth event id mismatch")
    if int(payload["version"]) != int(context["version"]):
        raise RuntimeError("local fast-auth revocation version mismatch")
    if not verify_rsa_signature(state["tpm_pub_pem"], message, holder_signature):
        raise RuntimeError("invalid local fast-auth signature")
    rsu_ms = round((time.perf_counter() - t1) * 1000, 3)
    return {"veh_fast_ms": vehicle_ms, "rsu_fast_ms": rsu_ms}


def print_report(result: dict[str, Any]) -> None:
    print("\n========== 本地角色级认证时间 ==========")
    print(f"时间：{result['time']}")
    print(f"车辆节点：{result['vehicle_id']}")
    print(f"测试轮次：{result['runs']}")
    print("\n四个核心时间：")
    for key, stats in result["metrics"].items():
        print(
            f"- {key}: avg={stats['avg']} ms, median={stats['median']} ms, "
            f"p95={stats['p95']} ms, min={stats['min']} ms, max={stats['max']} ms"
        )
    print("\n详细结果：")
    print(json.dumps(result, ensure_ascii=False, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="本地纯功能实现下的车辆端/RSU端强认证与快速认证时间基准")
    parser.add_argument("--vehicle-id", default="veh-001")
    parser.add_argument("--runs", type=int, default=20)
    args = parser.parse_args()

    agent = VehicleAgent(args.vehicle_id)
    strong_results = _repeat(args.runs, lambda: run_strong_once(agent))
    fast_results = _repeat(args.runs, lambda: run_fast_once(agent))

    result = {
        "time": _now_text(),
        "vehicle_id": args.vehicle_id,
        "runs": args.runs,
        "metrics": {
            "veh_strong_ms": _summary([item["veh_strong_ms"] for item in strong_results]),
            "rsu_strong_ms": _summary([item["rsu_strong_ms"] for item in strong_results]),
            "veh_fast_ms": _summary([item["veh_fast_ms"] for item in fast_results]),
            "rsu_fast_ms": _summary([item["rsu_fast_ms"] for item in fast_results]),
        },
        "strong_runs": strong_results,
        "fast_runs": fast_results,
    }
    print_report(result)


if __name__ == "__main__":
    main()
