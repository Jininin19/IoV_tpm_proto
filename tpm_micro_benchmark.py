from __future__ import annotations

import argparse
import base64
import json
import statistics
import time
from datetime import datetime
from typing import Any, Callable

from tpm_utils import TPMManager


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


def run_tpm_micro_benchmark(
    vehicle_id: str,
    warmup: int = 20,
    runs: int = 100,
    message_bytes: int = 256,
) -> dict[str, Any]:
    tpm = TPMManager(vehicle_id)

    init_timings, _ = _benchmark_ms(warmup, runs, lambda _: tpm.initialize())
    pem_timings, pem_outputs = _benchmark_ms(warmup, runs, lambda _: tpm.public_pem())

    sign_payload = b"A" * message_bytes
    sign_timings, signatures = _benchmark_ms(warmup, runs, lambda idx: tpm.sign(sign_payload + str(idx).encode("utf-8")))

    raw_signature_sizes = [len(base64.b64decode(item)) for item in signatures]
    b64_signature_sizes = [len(item.encode("utf-8")) for item in signatures]
    pem_sizes = [len(str(item).encode("utf-8")) for item in pem_outputs]

    return {
        "time": _now_text(),
        "vehicle_id": vehicle_id,
        "tpm_mode": tpm.describe_mode(),
        "warmup": warmup,
        "runs": runs,
        "message_bytes": message_bytes,
        "metrics_ms": {
            "tpm_initialize_ms": _summarize(init_timings),
            "tpm_public_export_ms": _summarize(pem_timings),
            "tpm_sign_ms": _summarize(sign_timings),
        },
        "size_bytes": {
            "tpm_public_pem_bytes": _summarize([float(item) for item in pem_sizes]),
            "tpm_signature_raw_bytes": _summarize([float(item) for item in raw_signature_sizes]),
            "tpm_signature_b64_bytes": _summarize([float(item) for item in b64_signature_sizes]),
        },
    }


def print_report(result: dict[str, Any]) -> None:
    print("\n========== TPM 纯调用微基准 ==========")
    print(f"时间：{result['time']}")
    print(f"车辆节点：{result['vehicle_id']}")
    print(f"TPM运行模式：{result['tpm_mode']}")
    print(f"预热次数：{result['warmup']}")
    print(f"正式次数：{result['runs']}")
    print(f"签名消息长度：{result['message_bytes']} 字节")
    print("\n时间指标（ms）：")
    for key, value in result["metrics_ms"].items():
        print(
            f"- {key}: avg={value['avg']} ms, median={value['median']} ms, "
            f"p95={value['p95']} ms, min={value['min']} ms, max={value['max']} ms"
        )
    print("\n大小指标（bytes）：")
    for key, value in result["size_bytes"].items():
        print(
            f"- {key}: avg={value['avg']} bytes, median={value['median']} bytes, "
            f"p95={value['p95']} bytes, min={value['min']} bytes, max={value['max']} bytes"
        )
    print("\n详细结果：")
    print(json.dumps(result, ensure_ascii=False, indent=2))


def main() -> None:
    parser = argparse.ArgumentParser(description="测量树莓派车辆端的 TPM 纯调用开销")
    parser.add_argument("--vehicle-id", default="veh-001")
    parser.add_argument("--warmup", type=int, default=20)
    parser.add_argument("--runs", type=int, default=100)
    parser.add_argument("--message-bytes", type=int, default=256)
    args = parser.parse_args()

    result = run_tpm_micro_benchmark(
        vehicle_id=args.vehicle_id,
        warmup=args.warmup,
        runs=args.runs,
        message_bytes=args.message_bytes,
    )
    print_report(result)


if __name__ == "__main__":
    main()
