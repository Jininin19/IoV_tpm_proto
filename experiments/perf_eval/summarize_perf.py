from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path
from typing import Any

from experiments.common import read_jsonl, summarize_latencies, write_csv, write_json


def _load_measure_sec(input_dir: Path) -> float:
    snapshot_path = input_dir / "raw_logs" / "config_snapshot.json"
    if not snapshot_path.exists():
        return 1.0
    snapshot = json.loads(snapshot_path.read_text(encoding="utf-8"))
    return float(snapshot.get("measure_sec", 1.0) or 1.0)


def _metric_block(rows: list[dict[str, Any]], measure_sec: float) -> dict[str, Any]:
    success_rows = [row for row in rows if row.get("result") == "success"]
    latency_summary = summarize_latencies([float(row.get("latency_ms", 0.0)) for row in success_rows])
    request_count = len(rows)
    success_count = len(success_rows)
    reject_count = request_count - success_count
    return {
        "request_count": request_count,
        "success_count": success_count,
        "reject_count": reject_count,
        "success_ratio": round((success_count / request_count), 4) if request_count else 0.0,
        "request_throughput_req_s": round((request_count / measure_sec), 3) if measure_sec else 0.0,
        "success_throughput_req_s": round((success_count / measure_sec), 3) if measure_sec else 0.0,
        "avg_latency_ms": latency_summary["avg_latency_ms"],
        "p95_latency_ms": latency_summary["p95_latency_ms"],
        "p99_latency_ms": latency_summary["p99_latency_ms"],
        "min_latency_ms": latency_summary["min_latency_ms"],
        "max_latency_ms": latency_summary["max_latency_ms"],
    }


def summarize_perf_run(input_dir: Path) -> list[dict[str, Any]]:
    rows = read_jsonl(input_dir / "raw_logs" / "request_log.jsonl")
    measure_sec = _load_measure_sec(input_dir)
    grouped: dict[tuple[Any, ...], list[dict[str, Any]]] = defaultdict(list)

    for row in rows:
        key = (
            row["scenario"],
            int(row["repeat"]),
            int(row["concurrency"]),
            row.get("ratio"),
            row.get("malicious_ratio"),
        )
        grouped[key].append(row)

    summary_rows: list[dict[str, Any]] = []
    for (scenario, repeat, concurrency, ratio, malicious_ratio), items in sorted(grouped.items()):
        if scenario == "malicious_mix":
            legal_rows = [row for row in items if row.get("legal_request", True)]
            malicious_rows = [row for row in items if not row.get("legal_request", True)]
            legal_metrics = _metric_block(legal_rows, measure_sec)
            malicious_metrics = _metric_block(malicious_rows, measure_sec)
            summary_rows.append(
                {
                    "scenario": scenario,
                    "repeat": repeat,
                    "concurrency": concurrency,
                    "measure_sec": measure_sec,
                    "ratio": ratio,
                    "malicious_ratio": malicious_ratio,
                    "latency_scope": "successful_legal_requests",
                    "throughput_req_s": legal_metrics["success_throughput_req_s"],
                    "legal_request_count": legal_metrics["request_count"],
                    "legal_success_count": legal_metrics["success_count"],
                    "legal_reject_count": legal_metrics["reject_count"],
                    "legal_success_ratio": legal_metrics["success_ratio"],
                    "legal_request_throughput_req_s": legal_metrics["request_throughput_req_s"],
                    "legal_success_throughput_req_s": legal_metrics["success_throughput_req_s"],
                    "legal_avg_latency_ms": legal_metrics["avg_latency_ms"],
                    "legal_p95_latency_ms": legal_metrics["p95_latency_ms"],
                    "legal_p99_latency_ms": legal_metrics["p99_latency_ms"],
                    "malicious_request_count": malicious_metrics["request_count"],
                    "malicious_success_count": malicious_metrics["success_count"],
                    "malicious_reject_count": malicious_metrics["reject_count"],
                    "malicious_reject_ratio": round(
                        (malicious_metrics["reject_count"] / malicious_metrics["request_count"]), 4
                    )
                    if malicious_metrics["request_count"]
                    else 0.0,
                    "malicious_request_throughput_req_s": malicious_metrics["request_throughput_req_s"],
                }
            )
            continue

        legal_rows = [row for row in items if row.get("legal_request", True)]
        metrics = _metric_block(legal_rows, measure_sec)
        summary_row: dict[str, Any] = {
            "scenario": scenario,
            "repeat": repeat,
            "concurrency": concurrency,
            "measure_sec": measure_sec,
            "ratio": ratio,
            "malicious_ratio": malicious_ratio,
            "latency_scope": "successful_legal_requests",
            "throughput_req_s": metrics["success_throughput_req_s"],
            "request_count": metrics["request_count"],
            "success_count": metrics["success_count"],
            "reject_count": metrics["reject_count"],
            "success_ratio": metrics["success_ratio"],
            "request_throughput_req_s": metrics["request_throughput_req_s"],
            "success_throughput_req_s": metrics["success_throughput_req_s"],
            "avg_latency_ms": metrics["avg_latency_ms"],
            "p95_latency_ms": metrics["p95_latency_ms"],
            "p99_latency_ms": metrics["p99_latency_ms"],
            "min_latency_ms": metrics["min_latency_ms"],
            "max_latency_ms": metrics["max_latency_ms"],
        }
        if scenario == "mixed_load":
            strong_rows = [row for row in legal_rows if row.get("phase") == "strong_auth"]
            fast_rows = [row for row in legal_rows if row.get("phase") == "fast_auth"]
            summary_row.update(
                {
                    "strong_auth_request_count": len(strong_rows),
                    "fast_auth_request_count": len(fast_rows),
                    "strong_auth_share": round((len(strong_rows) / len(legal_rows)), 4) if legal_rows else 0.0,
                    "fast_auth_share": round((len(fast_rows) / len(legal_rows)), 4) if legal_rows else 0.0,
                }
            )
        summary_rows.append(summary_row)

    fieldnames = [
        "scenario",
        "repeat",
        "concurrency",
        "measure_sec",
        "ratio",
        "malicious_ratio",
        "latency_scope",
        "throughput_req_s",
        "request_count",
        "success_count",
        "reject_count",
        "success_ratio",
        "request_throughput_req_s",
        "success_throughput_req_s",
        "avg_latency_ms",
        "p95_latency_ms",
        "p99_latency_ms",
        "min_latency_ms",
        "max_latency_ms",
        "strong_auth_request_count",
        "fast_auth_request_count",
        "strong_auth_share",
        "fast_auth_share",
        "legal_request_count",
        "legal_success_count",
        "legal_reject_count",
        "legal_success_ratio",
        "legal_request_throughput_req_s",
        "legal_success_throughput_req_s",
        "legal_avg_latency_ms",
        "legal_p95_latency_ms",
        "legal_p99_latency_ms",
        "malicious_request_count",
        "malicious_success_count",
        "malicious_reject_count",
        "malicious_reject_ratio",
        "malicious_request_throughput_req_s",
    ]
    write_csv(input_dir / "summaries" / "perf_summary.csv", summary_rows, fieldnames)
    write_json(input_dir / "summaries" / "perf_summary.json", summary_rows)
    return summary_rows


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize performance evaluation outputs")
    parser.add_argument("--input", required=True)
    args = parser.parse_args()
    print(summarize_perf_run(Path(args.input)))


if __name__ == "__main__":
    main()
