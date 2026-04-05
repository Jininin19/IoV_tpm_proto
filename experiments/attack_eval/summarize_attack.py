from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from experiments.common import read_jsonl, write_csv, write_json


def summarize_attack_run(input_dir: Path) -> dict[str, Any]:
    request_rows = read_jsonl(input_dir / "raw_logs" / "request_log.jsonl")
    governance_rows = read_jsonl(input_dir / "raw_logs" / "governance_log.jsonl")
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in request_rows:
        grouped[row["scenario"]].append(row)

    attack_rows = []
    for scenario, rows in grouped.items():
        fail_counter = Counter(row["fail_reason"] for row in rows if row["result"] != "success")
        attack_rows.append(
            {
                "scenario": scenario,
                "total_count": len(rows),
                "reject_count": sum(1 for row in rows if row["result"] != "success"),
                "success_count": sum(1 for row in rows if row["result"] == "success"),
                "avg_latency_ms": round(sum(float(row["latency_ms"]) for row in rows) / len(rows), 3) if rows else 0.0,
                "fail_reason_distribution": dict(sorted(fail_counter.items())),
            }
        )

    revocation_rows = [
        {
            "event_id": row.get("event_id"),
            "vehicle_id_ground_truth": row.get("vehicle_id_ground_truth"),
            "trace_success": row.get("trace_success"),
            "recovered_identity": row.get("recovered_identity"),
            "version_new": row.get("version_new"),
            "effective_delay_ms": row.get("effective_delay_ms"),
        }
        for row in governance_rows
    ]

    write_csv(
        input_dir / "summaries" / "attack_summary.csv",
        attack_rows,
        ["scenario", "total_count", "reject_count", "success_count", "avg_latency_ms", "fail_reason_distribution"],
    )
    write_csv(
        input_dir / "summaries" / "revocation_summary.csv",
        revocation_rows,
        ["event_id", "vehicle_id_ground_truth", "trace_success", "recovered_identity", "version_new", "effective_delay_ms"],
    )
    payload = {"attack_summary": attack_rows, "revocation_summary": revocation_rows}
    write_json(input_dir / "summaries" / "attack_summary.json", payload)
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarize attack evaluation results")
    parser.add_argument("--input", required=True)
    args = parser.parse_args()
    summary = summarize_attack_run(Path(args.input))
    print(summary)


if __name__ == "__main__":
    main()
