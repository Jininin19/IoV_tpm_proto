from __future__ import annotations

import argparse
import copy
import random
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Callable

import requests

from experiments.common import (
    append_jsonl,
    copy_config_snapshot,
    load_yaml,
    make_run_dir,
    normalize_reason,
    summarize_latencies,
    write_csv,
    write_json,
)
from experiments.protocol_client import (
    build_agent,
    capture_fast_request,
    capture_strong_request,
    ensure_fast_ready,
    ensure_registered,
    probe_services,
    send_fast_request,
    send_strong_request,
)
from experiments.resource_monitor import ResourceMonitor


def _perf_request_record(
    *,
    scenario: str,
    repeat: int,
    concurrency: int,
    vehicle_id: str,
    mode: str,
    phase: str,
    result: dict[str, Any],
    legal_request: bool,
    ratio: str | None = None,
    malicious_ratio: float | None = None,
    traffic_role: str | None = None,
) -> dict[str, Any]:
    record = {
        "request_id": uuid.uuid4().hex,
        "timestamp": time.time(),
        "scenario": scenario,
        "repeat": repeat,
        "concurrency": concurrency,
        "vehicle_id": vehicle_id,
        "mode": mode,
        "phase": phase,
        "legal_request": legal_request,
        "result": "success" if result.get("ok") else "reject",
        "fail_reason": normalize_reason(result.get("reason")),
        "raw_reason": result.get("reason"),
        "latency_ms": result.get("elapsed_ms", 0.0),
        "http_status": result.get("http_status"),
    }
    if ratio is not None:
        record["ratio"] = ratio
    if malicious_ratio is not None:
        record["malicious_ratio"] = malicious_ratio
    if traffic_role is not None:
        record["traffic_role"] = traffic_role
    return record


def _exception_result(exc: Exception, started_at: float) -> dict[str, Any]:
    reason = str(exc) or exc.__class__.__name__
    if isinstance(exc, requests.exceptions.Timeout):
        reason = f"timeout: {reason}"
    return {
        "ok": False,
        "reason": reason,
        "http_status": None,
        "elapsed_ms": round((time.perf_counter() - started_at) * 1000, 3),
    }


def _prepare_agents(prefix: str, count: int, need_fast: bool = False, worker_urls: list[str] | None = None) -> list[Any]:
    agents = []
    for idx in range(count):
        worker_url = None
        if worker_urls:
            worker_url = worker_urls[idx % len(worker_urls)]
        agent = build_agent(f"{prefix}-{idx:03d}", worker_url=worker_url)
        ensure_registered(agent)
        if need_fast:
            ensure_fast_ready(agent)
        agents.append(agent)
    return agents


def _parse_ratio(text: str) -> tuple[int, int]:
    left, right = text.split(":")
    return int(left), int(right)


def _run_workers(
    *,
    scenario: str,
    repeat: int,
    concurrency: int,
    warmup_sec: float,
    measure_sec: float,
    worker_factories: list[Callable[[float, float], dict[str, Any]]],
) -> list[dict[str, Any]]:
    start_at = time.time() + 0.25
    warmup_deadline = start_at + warmup_sec
    stop_at = warmup_deadline + measure_sec
    start_event = threading.Event()

    def wrapped(factory: Callable[[float, float], dict[str, Any]]) -> dict[str, Any]:
        start_event.wait()
        return factory(warmup_deadline, stop_at)

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = [executor.submit(wrapped, factory) for factory in worker_factories]
        time.sleep(max(0.0, start_at - time.time()))
        start_event.set()
        results: list[dict[str, Any]] = []
        for future in futures:
            try:
                results.append(future.result())
            except Exception as exc:
                print(f"[bench_runner] worker failed but continue: {exc}")
                results.append({"latencies": [], "total_count": 0, "success_count": 0})
        return results


def _strong_worker(agent: Any, scenario: str, repeat: int, concurrency: int, request_log: Path) -> Callable[[float, float], dict[str, Any]]:
    def run(warmup_deadline: float, stop_at: float) -> dict[str, Any]:
        latencies: list[float] = []
        total_count = 0
        success_count = 0
        while time.time() < stop_at:
            started_at = time.perf_counter()
            try:
                request_payload, context = capture_strong_request(agent)
                result = send_strong_request(agent, request_payload, context=context, log_result=False)
            except Exception as exc:
                result = _exception_result(exc, started_at)
            total_count += 1
            if result.get("ok"):
                success_count += 1
            if time.time() >= warmup_deadline:
                latencies.append(float(result.get("elapsed_ms", 0.0)))
                append_jsonl(
                    request_log,
                    _perf_request_record(
                        scenario=scenario,
                        repeat=repeat,
                        concurrency=concurrency,
                        vehicle_id=agent.vehicle_id,
                        mode="normal",
                        phase="strong_auth",
                        result=result,
                        legal_request=True,
                        traffic_role="legal",
                    ),
                )
        return {"latencies": latencies, "total_count": total_count, "success_count": success_count}

    return run


def _fast_worker(
    agent: Any,
    scenario: str,
    repeat: int,
    concurrency: int,
    request_log: Path,
    *,
    malicious_ratio: float | None = None,
    traffic_role: str = "legal",
) -> Callable[[float, float], dict[str, Any]]:
    def run(warmup_deadline: float, stop_at: float) -> dict[str, Any]:
        latencies: list[float] = []
        total_count = 0
        success_count = 0
        while time.time() < stop_at:
            started_at = time.perf_counter()
            try:
                ensure_fast_ready(agent)
                request_payload, _context = capture_fast_request(agent)
                result = send_fast_request(agent, request_payload, log_result=False)
            except Exception as exc:
                result = _exception_result(exc, started_at)
            total_count += 1
            if result.get("ok"):
                success_count += 1
            if time.time() >= warmup_deadline:
                latencies.append(float(result.get("elapsed_ms", 0.0)))
                append_jsonl(
                    request_log,
                    _perf_request_record(
                        scenario=scenario,
                        repeat=repeat,
                        concurrency=concurrency,
                        vehicle_id=agent.vehicle_id,
                        mode="normal",
                        phase="fast_auth",
                        result=result,
                        legal_request=True,
                        malicious_ratio=malicious_ratio,
                        traffic_role=traffic_role,
                    ),
                )
        return {"latencies": latencies, "total_count": total_count, "success_count": success_count}

    return run


def _mixed_worker(
    agent: Any,
    scenario: str,
    repeat: int,
    concurrency: int,
    request_log: Path,
    strong_weight: int,
    fast_weight: int,
) -> Callable[[float, float], dict[str, Any]]:
    population = ["strong_auth"] * strong_weight + ["fast_auth"] * fast_weight
    ratio_text = f"{strong_weight}:{fast_weight}"

    def run(warmup_deadline: float, stop_at: float) -> dict[str, Any]:
        latencies: list[float] = []
        total_count = 0
        success_count = 0
        while time.time() < stop_at:
            choice = random.choice(population)
            started_at = time.perf_counter()
            try:
                if choice == "strong_auth":
                    request_payload, context = capture_strong_request(agent)
                    result = send_strong_request(agent, request_payload, context=context, log_result=False)
                else:
                    ensure_fast_ready(agent)
                    request_payload, _context = capture_fast_request(agent)
                    result = send_fast_request(agent, request_payload, log_result=False)
            except Exception as exc:
                result = _exception_result(exc, started_at)
            total_count += 1
            if result.get("ok"):
                success_count += 1
            if time.time() >= warmup_deadline:
                latencies.append(float(result.get("elapsed_ms", 0.0)))
                append_jsonl(
                    request_log,
                    _perf_request_record(
                        scenario=scenario,
                        repeat=repeat,
                        concurrency=concurrency,
                        vehicle_id=agent.vehicle_id,
                        mode="mixed",
                        phase=choice,
                        result=result,
                        legal_request=True,
                        ratio=ratio_text,
                        traffic_role="legal",
                    ),
                )
        return {"latencies": latencies, "total_count": total_count, "success_count": success_count}

    return run


def _malicious_replay_worker(
    agent: Any,
    scenario: str,
    repeat: int,
    concurrency: int,
    request_log: Path,
    malicious_ratio: float,
) -> Callable[[float, float], dict[str, Any]]:
    replay_request: dict[str, Any] | None = None
    replay_context: dict[str, Any] | None = None

    def run(warmup_deadline: float, stop_at: float) -> dict[str, Any]:
        nonlocal replay_request, replay_context
        latencies: list[float] = []
        total_count = 0
        success_count = 0
        while time.time() < stop_at:
            started_at = time.perf_counter()
            try:
                if replay_request is None or replay_context is None:
                    replay_request, replay_context = capture_strong_request(agent)
                    _seed_result = send_strong_request(agent, replay_request, context=replay_context, log_result=False)
                    del _seed_result
                result = send_strong_request(agent, copy.deepcopy(replay_request), context=replay_context, log_result=False)
            except Exception as exc:
                result = _exception_result(exc, started_at)
            total_count += 1
            if result.get("ok"):
                success_count += 1
            if time.time() >= warmup_deadline:
                latencies.append(float(result.get("elapsed_ms", 0.0)))
                append_jsonl(
                    request_log,
                    _perf_request_record(
                        scenario=scenario,
                        repeat=repeat,
                        concurrency=concurrency,
                        vehicle_id=agent.vehicle_id,
                        mode="malicious",
                        phase="strong_auth",
                        result=result,
                        legal_request=False,
                        malicious_ratio=malicious_ratio,
                        traffic_role="malicious",
                    ),
                )
        return {"latencies": latencies, "total_count": total_count, "success_count": success_count}

    return run


def _summarize_workers(
    *,
    scenario: str,
    repeat: int,
    concurrency: int,
    measure_sec: float,
    worker_results: list[dict[str, Any]],
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    latencies: list[float] = []
    total_count = 0
    success_count = 0
    for item in worker_results:
        latencies.extend(item["latencies"])
        total_count += int(item["total_count"])
        success_count += int(item["success_count"])
    summary = summarize_latencies(latencies)
    summary.update(
        {
            "scenario": scenario,
            "repeat": repeat,
            "concurrency": concurrency,
            "measure_sec": measure_sec,
            "throughput_req_s": round((summary["count"] / measure_sec), 3) if measure_sec else 0.0,
            "success_count": success_count,
            "total_count": total_count,
            "success_ratio": round((success_count / total_count), 4) if total_count else 0.0,
        }
    )
    if extra:
        summary.update(extra)
    return summary


def run_strong_and_fast(config: dict[str, Any], run_dir: Path, request_log: Path) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    concurrency_levels = [int(item) for item in config.get("concurrency_levels", [1, 5, 10, 20])]
    warmup_sec = float(config.get("warmup_sec", 2))
    measure_sec = float(config.get("measure_sec", 5))
    repeat = int(config.get("repeat", 2))
    vehicle_factor = int(config.get("vehicle_pool_factor", 2))
    max_concurrency = max(concurrency_levels)
    worker_urls = [str(item).rstrip("/") for item in config.get("vehicle_workers", [])]

    strong_agents = _prepare_agents("perf-strong", max_concurrency * vehicle_factor, need_fast=False, worker_urls=worker_urls)
    fast_agents = _prepare_agents("perf-fast", max_concurrency * vehicle_factor, need_fast=True, worker_urls=worker_urls)

    for iteration in range(1, repeat + 1):
        for concurrency in concurrency_levels:
            strong_results = _run_workers(
                scenario="strong_auth",
                repeat=iteration,
                concurrency=concurrency,
                warmup_sec=warmup_sec,
                measure_sec=measure_sec,
                worker_factories=[
                    _strong_worker(strong_agents[idx], "strong_auth", iteration, concurrency, request_log)
                    for idx in range(concurrency)
                ],
            )
            summaries.append(_summarize_workers(scenario="strong_auth", repeat=iteration, concurrency=concurrency, measure_sec=measure_sec, worker_results=strong_results))

            fast_results = _run_workers(
                scenario="fast_auth",
                repeat=iteration,
                concurrency=concurrency,
                warmup_sec=warmup_sec,
                measure_sec=measure_sec,
                worker_factories=[
                    _fast_worker(fast_agents[idx], "fast_auth", iteration, concurrency, request_log)
                    for idx in range(concurrency)
                ],
            )
            summaries.append(_summarize_workers(scenario="fast_auth", repeat=iteration, concurrency=concurrency, measure_sec=measure_sec, worker_results=fast_results))
    return summaries


def run_mixed_load(config: dict[str, Any], run_dir: Path, request_log: Path) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    ratios = [str(item) for item in config.get("mixed_ratios", ["1:1", "1:4", "1:9"])]
    warmup_sec = float(config.get("warmup_sec", 2))
    measure_sec = float(config.get("measure_sec", 5))
    repeat = int(config.get("repeat", 2))
    concurrency = int(config.get("mixed_concurrency", max(config.get("concurrency_levels", [10]))))
    worker_urls = [str(item).rstrip("/") for item in config.get("vehicle_workers", [])]
    agents = _prepare_agents("perf-mixed", concurrency * int(config.get("vehicle_pool_factor", 2)), need_fast=True, worker_urls=worker_urls)

    for iteration in range(1, repeat + 1):
        for ratio_text in ratios:
            strong_weight, fast_weight = _parse_ratio(ratio_text)
            worker_results = _run_workers(
                scenario="mixed_load",
                repeat=iteration,
                concurrency=concurrency,
                warmup_sec=warmup_sec,
                measure_sec=measure_sec,
                worker_factories=[
                    _mixed_worker(agents[idx], "mixed_load", iteration, concurrency, request_log, strong_weight, fast_weight)
                    for idx in range(concurrency)
                ],
            )
            summaries.append(
                _summarize_workers(
                    scenario="mixed_load",
                    repeat=iteration,
                    concurrency=concurrency,
                    measure_sec=measure_sec,
                    worker_results=worker_results,
                    extra={"ratio": ratio_text, "rsu_mode": config.get("rsu_mode", "single")},
                )
            )
    return summaries


def run_malicious_mix(config: dict[str, Any], run_dir: Path, request_log: Path) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    warmup_sec = float(config.get("warmup_sec", 2))
    measure_sec = float(config.get("measure_sec", 5))
    repeat = int(config.get("repeat", 2))
    total_concurrency = int(config.get("attack_mix_concurrency", max(config.get("concurrency_levels", [10]))))
    malicious_ratios = [float(item) for item in config.get("malicious_ratios", [0.0, 0.1, 0.2, 0.3])]
    vehicle_factor = int(config.get("vehicle_pool_factor", 2))
    worker_urls = [str(item).rstrip("/") for item in config.get("vehicle_workers", [])]
    normal_agents = _prepare_agents("perf-mal-normal", total_concurrency * vehicle_factor, need_fast=True, worker_urls=worker_urls)
    malicious_agents = _prepare_agents("perf-mal-attack", total_concurrency * vehicle_factor, need_fast=False, worker_urls=worker_urls)

    for iteration in range(1, repeat + 1):
        for malicious_ratio in malicious_ratios:
            malicious_workers = int(round(total_concurrency * malicious_ratio))
            legal_workers = max(1, total_concurrency - malicious_workers)
            worker_factories: list[Callable[[float, float], dict[str, Any]]] = []
            for idx in range(legal_workers):
                worker_factories.append(
                    _fast_worker(
                        normal_agents[idx],
                        "malicious_mix",
                        iteration,
                        total_concurrency,
                        request_log,
                        malicious_ratio=malicious_ratio,
                    )
                )
            for idx in range(malicious_workers):
                worker_factories.append(
                    _malicious_replay_worker(
                        malicious_agents[idx],
                        "malicious_mix",
                        iteration,
                        total_concurrency,
                        request_log,
                        malicious_ratio,
                    )
                )
            worker_results = _run_workers(
                scenario="malicious_mix",
                repeat=iteration,
                concurrency=len(worker_factories),
                warmup_sec=warmup_sec,
                measure_sec=measure_sec,
                worker_factories=worker_factories,
            )
            summary = _summarize_workers(
                scenario="malicious_mix",
                repeat=iteration,
                concurrency=len(worker_factories),
                measure_sec=measure_sec,
                worker_results=worker_results,
                extra={"malicious_ratio": malicious_ratio},
            )
            summaries.append(summary)
    return summaries


def build_resource_summary(resource_log: Path, output_path: Path) -> None:
    import csv

    if not resource_log.exists():
        write_csv(output_path, [], ["node_id", "node_type", "samples", "avg_cpu_percent", "avg_mem_mb"])
        return
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    with resource_log.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            grouped.setdefault((row["node_id"], row["node_type"]), []).append(row)
    rows = []
    for (node_id, node_type), items in grouped.items():
        rows.append(
            {
                "node_id": node_id,
                "node_type": node_type,
                "samples": len(items),
                "avg_cpu_percent": round(sum(float(item["cpu_percent"]) for item in items) / len(items), 3),
                "avg_mem_mb": round(sum(float(item["mem_mb"]) for item in items) / len(items), 3),
            }
        )
    write_csv(output_path, rows, ["node_id", "node_type", "samples", "avg_cpu_percent", "avg_mem_mb"])


def main() -> None:
    parser = argparse.ArgumentParser(description="Run performance experiments for the IoV TPM prototype")
    parser.add_argument("--config", required=True)
    args = parser.parse_args()

    config = load_yaml(args.config)
    services = probe_services()
    if not all(services.values()):
        raise SystemExit(f"services not ready: {services}")

    output_root = Path(config.get("output_dir", "experiments/outputs/perf_eval"))
    run_dir = make_run_dir(output_root, "run")
    copy_config_snapshot(config, run_dir / "raw_logs" / "config_snapshot.json")
    request_log = run_dir / "raw_logs" / "request_log.jsonl"
    resource_log = run_dir / "raw_logs" / "resource_log.csv"

    monitor = ResourceMonitor(resource_log, sample_interval_sec=float(config.get("resource_sample_interval_sec", 1.0)))
    monitor.start()
    try:
        rows = []
        rows.extend(run_strong_and_fast(config, run_dir, request_log))
        rows.extend(run_mixed_load(config, run_dir, request_log))
        rows.extend(run_malicious_mix(config, run_dir, request_log))
        write_csv(
            run_dir / "summaries" / "perf_summary.csv",
            rows,
            [
                "scenario",
                "repeat",
                "concurrency",
                "measure_sec",
                "count",
                "avg_latency_ms",
                "p95_latency_ms",
                "p99_latency_ms",
                "min_latency_ms",
                "max_latency_ms",
                "throughput_req_s",
                "success_count",
                "total_count",
                "success_ratio",
                "ratio",
                "rsu_mode",
                "malicious_ratio",
            ],
        )
        write_json(run_dir / "summaries" / "perf_summary.json", rows)
        build_resource_summary(resource_log, run_dir / "summaries" / "resource_summary.csv")
        print(run_dir)
    finally:
        monitor.stop()


if __name__ == "__main__":
    main()
