from __future__ import annotations

import argparse
import copy
import time
import uuid
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from crypto_utils import canonical_json
from experiments.common import (
    append_jsonl,
    copy_config_snapshot,
    load_yaml,
    make_run_dir,
    normalize_reason,
    write_csv,
    write_json,
)
from experiments.protocol_client import (
    build_agent,
    capture_fast_request,
    capture_strong_request,
    ensure_fast_ready,
    ensure_registered,
    ensure_strong_ready,
    probe_services,
    send_fast_request,
    send_strong_request,
    trace_and_revoke,
)
from experiments.reputation import ReputationConfig, state_of, update_reputation
from experiments.resource_monitor import ResourceMonitor


def _request_record(
    *,
    scenario: str,
    phase: str,
    vehicle_id: str,
    request_payload: dict[str, Any],
    result: dict[str, Any],
    mode: str,
    rsu_id: str,
    cycle_id: int | None = None,
    state_before: str = "",
    state_after: str = "",
    trace_triggered: bool = False,
    revocation_hit: bool = False,
) -> dict[str, Any]:
    token = request_payload.get("token") or {}
    token_payload = token.get("payload") or {}
    challenge = request_payload.get("challenge") or {}
    return {
        "request_id": uuid.uuid4().hex,
        "scenario": scenario,
        "cycle_id": cycle_id,
        "timestamp": time.time(),
        "vehicle_id": vehicle_id,
        "rsu_id": rsu_id,
        "phase": phase,
        "mode": mode,
        "domain": request_payload.get("domain") or challenge.get("domain"),
        "version": request_payload.get("version") or challenge.get("version"),
        "token_id": token_payload.get("token_id"),
        "token_exp": token_payload.get("expires_at"),
        "state_before": state_before,
        "state_after": state_after,
        "latency_ms": result.get("elapsed_ms", 0.0),
        "result": "success" if result.get("ok") else "reject",
        "fail_reason": normalize_reason(result.get("reason")),
        "raw_reason": result.get("reason"),
        "http_status": result.get("http_status"),
        "trace_triggered": trace_triggered,
        "revocation_hit": revocation_hit,
    }


def _append_request(log_path: Path, record: dict[str, Any]) -> None:
    append_jsonl(log_path, record)


def _aggregate_scenario(records: list[dict[str, Any]]) -> dict[str, Any]:
    fail_counter = Counter(record["fail_reason"] for record in records if record["result"] != "success")
    reject_count = sum(1 for record in records if record["result"] != "success")
    return {
        "total_count": len(records),
        "reject_count": reject_count,
        "success_count": len(records) - reject_count,
        "avg_latency_ms": round(sum(float(record["latency_ms"]) for record in records) / len(records), 3) if records else 0.0,
        "fail_reason_distribution": dict(sorted(fail_counter.items())),
    }


def _build_reputation_config(config: dict[str, Any]) -> ReputationConfig:
    return ReputationConfig(
        initial_rho=float(config.get("initial_rho", 1.0)),
        theta_high=float(config.get("theta1", 0.75)),
        theta_low=float(config.get("theta2", 0.5)),
        recovery_alpha=float(config.get("recovery_alpha", 0.04)),
        penalties={
            "strong_fail": float(config.get("penalties", {}).get("strong_fail", 0.08)),
            "fast_fail": float(config.get("penalties", {}).get("fast_fail", 0.05)),
            "ctx_conflict": float(config.get("penalties", {}).get("ctx_conflict", 0.07)),
            "high_freq_invalid": float(config.get("penalties", {}).get("high_freq_invalid", 0.06)),
        },
    )


def run_replay_attack(config: dict[str, Any], run_dir: Path, request_log: Path) -> dict[str, Any]:
    scenario = "strong_replay"
    agent = build_agent(config["target_nodes"]["replay"])
    ensure_registered(agent)
    request_payload, context = capture_strong_request(agent)
    seed_result = send_strong_request(agent, copy.deepcopy(request_payload), context=context, log_result=True)
    seed_record = _request_record(
        scenario=scenario,
        phase="strong_auth",
        vehicle_id=agent.vehicle_id,
        request_payload=request_payload,
        result=seed_result,
        mode="seed",
        rsu_id=config.get("rsu_id", "rsu-001"),
    )
    _append_request(request_log, seed_record)

    records = [seed_record]
    for _index in range(int(config.get("attack_rounds", 20))):
        replay_result = send_strong_request(agent, copy.deepcopy(request_payload), context=context, log_result=False)
        replay_record = _request_record(
            scenario=scenario,
            phase="strong_auth",
            vehicle_id=agent.vehicle_id,
            request_payload=request_payload,
            result=replay_result,
            mode="replay",
            rsu_id=config.get("rsu_id", "rsu-001"),
        )
        _append_request(request_log, replay_record)
        records.append(replay_record)
        time.sleep(float(config.get("replay_interval_sec", 0.0)))
    summary = _aggregate_scenario(records[1:])
    summary["seed_event_id"] = seed_result.get("event_id")
    return summary


def run_expired_token_attack(config: dict[str, Any], run_dir: Path, request_log: Path) -> dict[str, Any]:
    scenario = "expired_token_fast_auth"
    agent = build_agent(config["target_nodes"]["expired"])
    seed_result = ensure_strong_ready(agent)
    append_jsonl(
        request_log,
        _request_record(
            scenario=scenario,
            phase="strong_auth",
            vehicle_id=agent.vehicle_id,
            request_payload={"domain": None, "version": None},
            result=seed_result,
            mode="seed",
            rsu_id=config.get("rsu_id", "rsu-001"),
        ),
    )
    wait_sec = float(config.get("expired_wait_sec", config.get("token_ttl_sec", 6)))
    time.sleep(wait_sec)

    expired_token = agent.load_state().get("token")
    records: list[dict[str, Any]] = []
    for _index in range(int(config.get("attack_rounds", 20))):
        request_payload, _context = capture_fast_request(agent)
        request_payload["token"] = copy.deepcopy(expired_token)
        result = send_fast_request(agent, request_payload, log_result=False)
        record = _request_record(
            scenario=scenario,
            phase="fast_auth",
            vehicle_id=agent.vehicle_id,
            request_payload=request_payload,
            result=result,
            mode="expired_token",
            rsu_id=config.get("rsu_id", "rsu-001"),
        )
        _append_request(request_log, record)
        records.append(record)
    return _aggregate_scenario(records)


def run_context_tamper_attack(config: dict[str, Any], run_dir: Path, request_log: Path) -> dict[str, Any]:
    scenario = "context_tamper_fast_auth"
    agent = build_agent(config["target_nodes"]["tamper"])
    ensure_fast_ready(agent)
    tamper_field = str(config.get("context_tamper", {}).get("field", "version"))
    tamper_domain = str(config.get("context_tamper", {}).get("domain_value", "TAMPERED-DOMAIN"))
    version_delta = int(config.get("context_tamper", {}).get("version_delta", 1))
    records: list[dict[str, Any]] = []

    for _index in range(int(config.get("attack_rounds", 20))):
        request_payload, _context = capture_fast_request(agent)
        challenge = request_payload["challenge"]
        if tamper_field == "domain":
            challenge["domain"] = tamper_domain
        else:
            challenge["version"] = int(challenge["version"]) + version_delta
        request_payload["holder_signature"] = agent.tpm.sign(canonical_json(challenge))
        result = send_fast_request(agent, request_payload, log_result=False)
        record = _request_record(
            scenario=scenario,
            phase="fast_auth",
            vehicle_id=agent.vehicle_id,
            request_payload=request_payload,
            result=result,
            mode="context_tamper",
            rsu_id=config.get("rsu_id", "rsu-001"),
        )
        _append_request(request_log, record)
        records.append(record)
    return _aggregate_scenario(records)


def run_behavior_governance(config: dict[str, Any], run_dir: Path, request_log: Path, state_log: Path, governance_log: Path) -> dict[str, Any]:
    scenario = "behavior_governance"
    rep_cfg = _build_reputation_config(config)
    profiles = config.get("behavior_profile", {})
    rsu_id = config.get("rsu_id", "rsu-001")
    vehicle_ids = config["target_nodes"]["behavior"]
    agents = {role: build_agent(vehicle_id) for role, vehicle_id in vehicle_ids.items()}
    rep_state = {
        role: {
            "rho": rep_cfg.initial_rho,
            "level": state_of(rep_cfg.initial_rho, rep_cfg.theta_high, rep_cfg.theta_low),
            "revoked": False,
            "halted": False,
            "halt_cycle": None,
        }
        for role in agents
    }
    governance_records: list[dict[str, Any]] = []

    for role, agent in agents.items():
        ensure_registered(agent)
        ensure_strong_ready(agent)
        append_jsonl(
            state_log,
            {
                "vehicle_id": agent.vehicle_id,
                "role": role,
                "cycle_id": 0,
                "timestamp": time.time(),
                "event_summary": {"strong_fail": 0, "fast_fail": 0, "ctx_conflict": 0, "high_freq_invalid": 0},
                "penalty": 0.0,
                "recovery": 0.0,
                "rho_before": round(rep_cfg.initial_rho, 4),
                "rho_after": round(rep_cfg.initial_rho, 4),
                "level_before": rep_state[role]["level"],
                "level_after": rep_state[role]["level"],
                "governance_trigger": False,
                "halted": False,
            },
        )

    total_cycles = int(config.get("behavior_cycles", config.get("normal_rounds", 24)))
    max_reqs_per_window = int(config.get("max_reqs_per_window", 4))
    stop_on_low_threshold = bool(config.get("stop_on_low_threshold", True))

    for cycle in range(1, total_cycles + 1):
        active_roles = 0
        for role, agent in agents.items():
            if rep_state[role]["halted"]:
                continue
            active_roles += 1
            profile = profiles.get(role, {})
            state_before = rep_state[role]["level"]
            rho_before = float(rep_state[role]["rho"])
            event_summary = {"strong_fail": 0, "fast_fail": 0, "ctx_conflict": 0, "high_freq_invalid": 0}
            invalid_count = 0
            governance_trigger = False

            def handle_result(phase: str, request_payload: dict[str, Any], result: dict[str, Any], mode: str) -> None:
                nonlocal invalid_count
                normalized = normalize_reason(result.get("reason"))
                if not result.get("ok"):
                    invalid_count += 1
                    if phase == "strong_auth":
                        event_summary["strong_fail"] += 1
                    else:
                        event_summary["fast_fail"] += 1
                    if normalized in {"context_mismatch", "version_mismatch", "replay_detected"}:
                        event_summary["ctx_conflict"] += 1
                record = _request_record(
                    scenario=scenario,
                    phase=phase,
                    vehicle_id=agent.vehicle_id,
                    request_payload=request_payload,
                    result=result,
                    mode=mode,
                    rsu_id=rsu_id,
                    cycle_id=cycle,
                    state_before=state_before,
                    state_after=state_before,
                )
                _append_request(request_log, record)

            if role == "V_normal":
                request_payload, _context = capture_fast_request(agent)
                handle_result("fast_auth", request_payload, send_fast_request(agent, request_payload, log_result=False), "normal")
            else:
                burst_start = int(profile.get("burst_start", 1))
                burst_end = int(profile.get("burst_end", total_cycles))
                in_burst = burst_start <= cycle <= burst_end
                if role == "V_attack" and cycle % int(profile.get("refresh_strong_every", 6)) == 0:
                    strong_request, strong_context = capture_strong_request(agent)
                    handle_result(
                        "strong_auth",
                        strong_request,
                        send_strong_request(agent, strong_request, context=strong_context, log_result=False),
                        "refresh",
                    )
                if not in_burst:
                    request_payload, _context = capture_fast_request(agent)
                    handle_result("fast_auth", request_payload, send_fast_request(agent, request_payload, log_result=False), "normal")
                else:
                    tamper_times = int(profile.get("tamper_times", 1))
                    replay_times = int(profile.get("replay_times", 1))
                    for _idx in range(tamper_times):
                        request_payload, _context = capture_fast_request(agent)
                        request_payload["challenge"]["version"] = int(request_payload["challenge"]["version"]) + 1
                        request_payload["holder_signature"] = agent.tpm.sign(canonical_json(request_payload["challenge"]))
                        handle_result(
                            "fast_auth",
                            request_payload,
                            send_fast_request(agent, request_payload, log_result=False),
                            "tamper",
                        )
                    if replay_times > 0:
                        replay_request, replay_context = capture_strong_request(agent)
                        replay_seed = send_strong_request(agent, replay_request, context=replay_context, log_result=False)
                        handle_result("strong_auth", replay_request, replay_seed, "seed")
                        for _idx in range(replay_times):
                            handle_result(
                                "strong_auth",
                                replay_request,
                                send_strong_request(agent, copy.deepcopy(replay_request), context=replay_context, log_result=False),
                                "replay",
                            )

            if invalid_count >= max_reqs_per_window:
                event_summary["high_freq_invalid"] += 1

            rep_update = update_reputation(rho_before, event_summary, rep_cfg)
            rep_state[role]["rho"] = rep_update["rho_after"]
            rep_state[role]["level"] = rep_update["level_after"]

            if role == "V_attack" and not rep_state[role]["revoked"] and rep_update["level_after"] == "L_L":
                governance_trigger = True
                trigger_time = time.time()
                trace_result = trace_and_revoke(agent, agent.load_state().get("last_event_id", ""))
                first_block_time = None
                post_attempts = int(profile.get("post_revoke_attempts", 3))
                for _idx in range(post_attempts):
                    request_payload, context = capture_strong_request(agent)
                    post_result = send_strong_request(agent, request_payload, context=context, log_result=False)
                    if not post_result.get("ok") and first_block_time is None:
                        first_block_time = time.time()
                    post_record = _request_record(
                        scenario=scenario,
                        phase="strong_auth",
                        vehicle_id=agent.vehicle_id,
                        request_payload=request_payload,
                        result=post_result,
                        mode="post_revoke",
                        rsu_id=rsu_id,
                        cycle_id=cycle,
                        state_before=rep_update["level_after"],
                        state_after=rep_update["level_after"],
                        trace_triggered=True,
                        revocation_hit=normalize_reason(post_result.get("reason")) in {"revoked", "version_mismatch"},
                    )
                    _append_request(request_log, post_record)
                governance_record = {
                    "event_id": agent.load_state().get("last_event_id"),
                    "vehicle_id_ground_truth": agent.vehicle_id,
                    "trigger_time": trigger_time,
                    "trace_start_time": trigger_time,
                    "trace_end_time": time.time(),
                    "trace_success": bool(trace_result.get("trace_ok")),
                    "recovered_identity": trace_result.get("trace_member_id"),
                    "revoke_publish_time": time.time(),
                    "version_new": trace_result.get("version"),
                    "rsu_sync_complete_time": time.time(),
                    "first_block_time": first_block_time,
                    "effective_delay_ms": round(((first_block_time or time.time()) - trigger_time) * 1000, 3),
                }
                append_jsonl(governance_log, governance_record)
                governance_records.append(governance_record)
                rep_state[role]["revoked"] = True

            halted = False
            if stop_on_low_threshold and rep_update["level_after"] == "L_L":
                halted = True
                rep_state[role]["halted"] = True
                rep_state[role]["halt_cycle"] = cycle

            state_record = {
                "vehicle_id": agent.vehicle_id,
                "role": role,
                "cycle_id": cycle,
                "timestamp": time.time(),
                "event_summary": event_summary,
                "penalty": rep_update["penalty"],
                "recovery": rep_update["recovery"],
                "rho_before": round(rho_before, 4),
                "rho_after": rep_update["rho_after"],
                "level_before": state_before,
                "level_after": rep_update["level_after"],
                "governance_trigger": governance_trigger,
                "halted": halted,
            }
            append_jsonl(state_log, state_record)
        if active_roles == 0:
            break

    state_rows = [row for row in Path(state_log).read_text(encoding="utf-8").splitlines() if row.strip()]
    summary = {
        "cycles_configured": total_cycles,
        "state_entries": len(state_rows),
        "governance_count": len(governance_records),
        "final_levels": {role: state["level"] for role, state in rep_state.items()},
        "final_rho": {role: state["rho"] for role, state in rep_state.items()},
        "halt_cycles": {role: state["halt_cycle"] for role, state in rep_state.items()},
    }
    return summary

def build_attack_summary(run_dir: Path) -> dict[str, Any]:
    request_rows = []
    request_log = run_dir / "raw_logs" / "request_log.jsonl"
    if request_log.exists():
        for line in request_log.read_text(encoding="utf-8").splitlines():
            if line.strip():
                import json

                request_rows.append(json.loads(line))
    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in request_rows:
        grouped[row["scenario"]].append(row)
    summary = {scenario: _aggregate_scenario(rows) for scenario, rows in grouped.items()}
    write_json(run_dir / "summaries" / "attack_summary.json", summary)
    csv_rows = []
    for scenario, item in summary.items():
        csv_rows.append(
            {
                "scenario": scenario,
                "total_count": item["total_count"],
                "reject_count": item["reject_count"],
                "success_count": item["success_count"],
                "avg_latency_ms": item["avg_latency_ms"],
                "fail_reason_distribution": item["fail_reason_distribution"],
            }
        )
    write_csv(
        run_dir / "summaries" / "attack_summary.csv",
        csv_rows,
        ["scenario", "total_count", "reject_count", "success_count", "avg_latency_ms", "fail_reason_distribution"],
    )
    return summary


def main() -> None:
    parser = argparse.ArgumentParser(description="Run attack evaluation scenarios for the IoV TPM prototype")
    parser.add_argument("--config", required=True)
    args = parser.parse_args()

    config = load_yaml(args.config)
    services = probe_services()
    if not all(services.values()):
        raise SystemExit(f"services not ready: {services}")

    output_root = Path(config.get("output_dir", "experiments/outputs/attack_eval"))
    run_dir = make_run_dir(output_root, "run")
    copy_config_snapshot(config, run_dir / "raw_logs" / "config_snapshot.json")
    request_log = run_dir / "raw_logs" / "request_log.jsonl"
    state_log = run_dir / "raw_logs" / "state_log.jsonl"
    governance_log = run_dir / "raw_logs" / "governance_log.jsonl"

    monitor = ResourceMonitor(run_dir / "raw_logs" / "resource_log.csv", sample_interval_sec=float(config.get("resource_sample_interval_sec", 1.0)))
    monitor.start()
    try:
        attack_summary = {
            "services": services,
            "strong_replay": run_replay_attack(config, run_dir, request_log),
            "expired_token_fast_auth": run_expired_token_attack(config, run_dir, request_log),
            "context_tamper_fast_auth": run_context_tamper_attack(config, run_dir, request_log),
            "behavior_governance": run_behavior_governance(config, run_dir, request_log, state_log, governance_log),
        }
        write_json(run_dir / "summaries" / "runner_summary.json", attack_summary)
        build_attack_summary(run_dir)
        print(run_dir)
    finally:
        monitor.stop()


if __name__ == "__main__":
    main()
