from __future__ import annotations

import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Any, Iterable


FAILURE_REASON_MAP = {
    "ok": "success",
    "replay-detected": "replay_detected",
    "unknown-nonce": "replay_detected",
    "stale-nonce": "replay_detected",
    "token-expired": "expired_token",
    "invalid-token-signature": "invalid_token_binding",
    "token-holder-mismatch": "invalid_token_binding",
    "domain-mismatch": "context_mismatch",
    "token-id-mismatch": "context_mismatch",
    "event-id-mismatch": "context_mismatch",
    "version-mismatch": "version_mismatch",
    "token-version-stale": "version_mismatch",
    "invalid-strong-proof": "proof_verify_fail",
    "invalid-proof-signature": "proof_verify_fail",
    "invalid-holder-signature": "proof_verify_fail",
    "invalid-credential": "proof_verify_fail",
    "revoked": "revoked",
    "missing-fields": "internal_error",
    "http-error": "internal_error",
}


def now_tag() -> str:
    return datetime.now().strftime("%Y%m%d_%H%M%S")


def load_yaml(path: str | Path) -> dict[str, Any]:
    content = Path(path).read_text(encoding="utf-8")
    try:
        import yaml
    except ModuleNotFoundError:
        data = json.loads(content)
    else:
        data = yaml.safe_load(content) or {}
    if not isinstance(data, dict):
        raise ValueError(f"configuration root must be a mapping: {path}")
    return data


def ensure_dir(path: str | Path) -> Path:
    target = Path(path)
    target.mkdir(parents=True, exist_ok=True)
    return target


def make_run_dir(base_dir: str | Path, prefix: str) -> Path:
    target = ensure_dir(Path(base_dir) / f"{prefix}_{now_tag()}")
    ensure_dir(target / "raw_logs")
    ensure_dir(target / "summaries")
    ensure_dir(target / "figures")
    return target


def write_json(path: str | Path, payload: Any) -> Path:
    target = Path(path)
    ensure_dir(target.parent)
    target.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return target


def append_jsonl(path: str | Path, record: dict[str, Any]) -> Path:
    target = Path(path)
    ensure_dir(target.parent)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, ensure_ascii=False) + "\n")
    return target


def write_csv(path: str | Path, rows: Iterable[dict[str, Any]], fieldnames: list[str]) -> Path:
    target = Path(path)
    ensure_dir(target.parent)
    with target.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fieldnames, extrasaction='ignore')
        writer.writeheader()
        for row in rows:
            writer.writerow(row)
    return target


def read_jsonl(path: str | Path) -> list[dict[str, Any]]:
    target = Path(path)
    if not target.exists():
        return []
    rows: list[dict[str, Any]] = []
    for idx, line in enumerate(target.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError:
            # Skip corrupted/truncated lines so post-processing can continue.
            print(f"[read_jsonl] skip invalid JSON line {idx} in {target}")
    return rows


def normalize_reason(reason: str | None) -> str:
    if not reason:
        return "success"
    return FAILURE_REASON_MAP.get(reason, reason.replace("-", "_"))


def percentile(values: list[float], ratio: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = max(0, min(len(ordered) - 1, int(round((len(ordered) - 1) * ratio))))
    return round(float(ordered[index]), 3)


def summarize_latencies(latencies: list[float]) -> dict[str, float | int]:
    if not latencies:
        return {
            "count": 0,
            "avg_latency_ms": 0.0,
            "p95_latency_ms": 0.0,
            "p99_latency_ms": 0.0,
            "min_latency_ms": 0.0,
            "max_latency_ms": 0.0,
        }
    return {
        "count": len(latencies),
        "avg_latency_ms": round(sum(latencies) / len(latencies), 3),
        "p95_latency_ms": percentile(latencies, 0.95),
        "p99_latency_ms": percentile(latencies, 0.99),
        "min_latency_ms": round(min(latencies), 3),
        "max_latency_ms": round(max(latencies), 3),
    }


def copy_config_snapshot(config: dict[str, Any], destination: str | Path) -> Path:
    return write_json(destination, config)


