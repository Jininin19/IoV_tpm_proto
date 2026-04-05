from __future__ import annotations

import argparse
import json
import statistics
import subprocess
import time
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from config import DEFAULT_DOMAIN
from crypto_utils import (
    build_member_public_key,
    build_revocation_tag,
    build_revocation_trapdoor,
    build_trace_handle,
    build_trace_reference,
    canonical_json,
    decrypt_revocation_trapdoor,
    issue_token,
    open_trace_handle,
)
from tpm_micro_benchmark import run_tpm_micro_benchmark
from vehicle_agent import VehicleAgent


def _now_text() -> str:
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def _summarize(values: list[float]) -> dict[str, float | int]:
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


def _benchmark_ms(warmup: int, runs: int, fn: Callable[[int], Any]) -> tuple[list[float], list[Any]]:
    timings: list[float] = []
    outputs: list[Any] = []
    for index in range(warmup + runs):
        t0 = time.perf_counter()
        output = fn(index)
        elapsed_ms = (time.perf_counter() - t0) * 1000
        if index >= warmup:
            timings.append(elapsed_ms)
            outputs.append(output)
    return timings, outputs


def _extract_avg(result: dict[str, Any], *keys: str) -> float:
    node: Any = result
    for key in keys:
        node = node[key]
    return float(node["avg_ms"] if "avg_ms" in node else node["avg"])


def _extract_avg_bytes(result: dict[str, Any], *keys: str) -> float:
    node: Any = result
    for key in keys:
        node = node[key]
    if "avg_bytes" in node:
        return float(node["avg_bytes"])
    return float(node["avg"])


def run_mcl_benchmark(executable: Path, warmup: int, runs: int) -> dict[str, Any]:
    proc = subprocess.run(
        [str(executable), "--warmup", str(warmup), "--runs", str(runs)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"mcl benchmark failed\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    return json.loads(proc.stdout)


def run_ticket_benchmark(agent: VehicleAgent, warmup: int, runs: int) -> dict[str, Any]:
    state = agent.load_state()
    tpm_pub_pem = state.get("tpm_pub_pem") or agent.ensure_identity()
    timings, outputs = _benchmark_ms(
        warmup,
        runs,
        lambda idx: issue_token(DEFAULT_DOMAIN, 1, tpm_pub_pem, f"ticket-bench-{idx}"),
    )
    sizes = [len(canonical_json(item)) for item in outputs]
    return {
        "ticket_issue_ms": _summarize(timings),
        "ticket_bytes": _summarize([float(item) for item in sizes]),
    }


def run_trace_revoke_local_benchmark(agent: VehicleAgent, warmup: int, runs: int) -> dict[str, Any]:
    state = agent.load_state()
    secrets_state = state.get("member_secrets")
    if not secrets_state:
        raise RuntimeError("missing member secrets, run register first")

    f_secret = int(secrets_state["f_secret"])
    k_secret = int(secrets_state["k_secret"])
    trace_handle = build_trace_handle(f_secret)
    trapdoor = build_revocation_trapdoor(k_secret)

    trace_open_timings, trace_refs = _benchmark_ms(
        warmup,
        runs,
        lambda _: build_trace_reference(build_member_public_key(open_trace_handle(trace_handle))),
    )
    revoke_decrypt_timings, recovered_keys = _benchmark_ms(
        warmup,
        runs,
        lambda _: decrypt_revocation_trapdoor(trapdoor),
    )
    revoke_tag_timings, revoke_tags = _benchmark_ms(
        warmup,
        runs,
        lambda idx: build_revocation_tag(2 + idx, DEFAULT_DOMAIN, k_secret),
    )

    trace_sizes = [len(canonical_json({"trace_handle": trace_handle, "trace_reference": ref})) for ref in trace_refs]
    revoke_sizes = [
        len(
            canonical_json(
                {
                    "revocation_trapdoor": trapdoor,
                    "recovered_k_secret": recovered_keys[idx],
                    "revocation_tag": revoke_tags[idx],
                }
            )
        )
        for idx in range(len(revoke_tags))
    ]

    trace_total = [trace_open_timings[idx] for idx in range(len(trace_open_timings))]
    revoke_total = [revoke_decrypt_timings[idx] + revoke_tag_timings[idx] for idx in range(len(revoke_tag_timings))]
    return {
        "trace_metrics_ms": {
            "trace_open_and_resolve_ms": _summarize(trace_open_timings),
            "trace_total_local_ms": _summarize(trace_total),
        },
        "revoke_metrics_ms": {
            "revoke_trapdoor_decrypt_ms": _summarize(revoke_decrypt_timings),
            "revoke_tag_rebuild_ms": _summarize(revoke_tag_timings),
            "revoke_total_local_ms": _summarize(revoke_total),
        },
        "trace_revoke_sizes": {
            "trace_artifact_bytes": _summarize([float(item) for item in trace_sizes]),
            "revoke_artifact_bytes": _summarize([float(item) for item in revoke_sizes]),
        },
    }


def build_hybrid_summary(
    tpm_result: dict[str, Any],
    mcl_result: dict[str, Any],
    ticket_result: dict[str, Any],
) -> dict[str, Any]:
    tpm_sign_ms = float(tpm_result["metrics_ms"]["tpm_sign_ms"]["avg"])
    tpm_signature_bytes = float(tpm_result["size_bytes"]["tpm_signature_b64_bytes"]["avg"])
    tpm_pub_bytes = float(tpm_result["size_bytes"]["tpm_public_pem_bytes"]["avg"])

    strong_build_ms = _extract_avg(mcl_result, "strong_auth_metrics", "strong_auth_build_total_ms")
    strong_verify_ms = _extract_avg(mcl_result, "strong_auth_metrics", "strong_auth_verify_total_ms")
    strong_pairing_bytes = _extract_avg_bytes(mcl_result, "strong_auth_sizes", "strong_auth_request_bytes")

    fast_verify_ms = _extract_avg(mcl_result, "fast_auth_metrics", "fast_auth_verify_total_ms")
    fast_hash_ms = _extract_avg(mcl_result, "fast_auth_metrics", "fast_auth_challenge_hash_ms")
    fast_pairing_bytes = _extract_avg_bytes(mcl_result, "fast_auth_sizes", "fast_auth_request_bytes")

    ticket_issue_ms = float(ticket_result["ticket_issue_ms"]["avg"])
    ticket_bytes = float(ticket_result["ticket_bytes"]["avg"])

    strong_vehicle_ms = round(strong_build_ms + tpm_sign_ms, 3)
    strong_rsu_ms = round(strong_verify_ms + ticket_issue_ms, 3)
    strong_total_ms = round(strong_vehicle_ms + strong_rsu_ms, 3)

    fast_vehicle_ms = round(fast_hash_ms + tpm_sign_ms, 3)
    fast_rsu_ms = round(fast_verify_ms, 3)
    fast_total_ms = round(fast_vehicle_ms + fast_rsu_ms, 3)

    strong_request_bytes = round(strong_pairing_bytes + tpm_signature_bytes + tpm_pub_bytes, 1)
    fast_request_bytes = round(ticket_bytes + tpm_signature_bytes + tpm_pub_bytes + fast_pairing_bytes, 1)

    return {
        "hybrid_metrics_ms": {
            "strong_auth_vehicle_local_ms": strong_vehicle_ms,
            "strong_auth_rsu_local_ms": strong_rsu_ms,
            "strong_auth_total_local_ms": strong_total_ms,
            "fast_auth_vehicle_local_ms": fast_vehicle_ms,
            "fast_auth_rsu_local_ms": fast_rsu_ms,
            "fast_auth_total_local_ms": fast_total_ms,
            "ticket_issue_ms": round(ticket_issue_ms, 3),
            "strong_vs_fast_ratio": round(strong_total_ms / fast_total_ms, 3) if fast_total_ms else 0.0,
        },
        "hybrid_size_bytes": {
            "strong_auth_request_bytes": strong_request_bytes,
            "fast_auth_request_bytes": fast_request_bytes,
            "ticket_bytes": round(ticket_bytes, 1),
            "tpm_signature_b64_bytes": round(tpm_signature_bytes, 1),
            "tpm_public_pem_bytes": round(tpm_pub_bytes, 1),
        },
    }


def run_protocol_micro_benchmark(
    vehicle_id: str,
    tpm_warmup: int,
    tpm_runs: int,
    tpm_message_bytes: int,
    mcl_executable: Path,
    mcl_warmup: int,
    mcl_runs: int,
) -> dict[str, Any]:
    agent = VehicleAgent(vehicle_id)
    agent.ensure_identity()

    tpm_result = run_tpm_micro_benchmark(
        vehicle_id=vehicle_id,
        warmup=tpm_warmup,
        runs=tpm_runs,
        message_bytes=tpm_message_bytes,
    )
    mcl_result = run_mcl_benchmark(mcl_executable, mcl_warmup, mcl_runs)
    ticket_result = run_ticket_benchmark(agent, tpm_warmup, tpm_runs)
    trace_revoke_result = run_trace_revoke_local_benchmark(agent, tpm_warmup, tpm_runs)
    hybrid_result = build_hybrid_summary(tpm_result, mcl_result, ticket_result)

    return {
        "time": _now_text(),
        "vehicle_id": vehicle_id,
        "sections": {
            "tpm_micro": tpm_result,
            "pairing_micro": mcl_result,
            "ticket_micro": ticket_result,
            "trace_revoke_micro": trace_revoke_result,
            "mcl_tpm_hybrid": hybrid_result,
        },
    }


def print_report(result: dict[str, Any]) -> None:
    sections = result["sections"]
    hybrid = sections["mcl_tpm_hybrid"]
    trace_revoke = sections["trace_revoke_micro"]

    print("\n========== 4.2 协议微观性能实验 ==========")
    print(f"时间：{result['time']}")
    print(f"车辆节点：{result['vehicle_id']}")
    print("\n核心混合指标（mcl + TPM）：")
    for key, value in hybrid["hybrid_metrics_ms"].items():
        unit = "ms" if key != "strong_vs_fast_ratio" else ""
        suffix = f" {unit}".rstrip()
        print(f"- {key}: {value}{suffix}")

    print("\n追溯与撤销局部指标：")
    for group_name in ("trace_metrics_ms", "revoke_metrics_ms"):
        for key, stats in trace_revoke[group_name].items():
            print(
                f"- {key}: avg={stats['avg']} ms, median={stats['median']} ms, "
                f"p95={stats['p95']} ms, min={stats['min']} ms, max={stats['max']} ms"
            )

    print("\n关键报文大小：")
    for key, value in hybrid["hybrid_size_bytes"].items():
        print(f"- {key}: {value} bytes")

    print("\n详细结果：")
    print(json.dumps(result, ensure_ascii=False, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="汇总 4.2 协议微观性能实验所需的 TPM、pairing、混合和追溯撤销指标")
    parser.add_argument("--vehicle-id", default="veh-001")
    parser.add_argument("--tpm-warmup", type=int, default=20)
    parser.add_argument("--tpm-runs", type=int, default=100)
    parser.add_argument("--tpm-message-bytes", type=int, default=256)
    parser.add_argument("--mcl-executable", default="mcl_benchmark/build/mcl_pairing_benchmark")
    parser.add_argument("--mcl-warmup", type=int, default=100)
    parser.add_argument("--mcl-runs", type=int, default=1000)
    args = parser.parse_args()

    result = run_protocol_micro_benchmark(
        vehicle_id=args.vehicle_id,
        tpm_warmup=args.tpm_warmup,
        tpm_runs=args.tpm_runs,
        tpm_message_bytes=args.tpm_message_bytes,
        mcl_executable=Path(args.mcl_executable),
        mcl_warmup=args.mcl_warmup,
        mcl_runs=args.mcl_runs,
    )
    print_report(result)


if __name__ == "__main__":
    main()
