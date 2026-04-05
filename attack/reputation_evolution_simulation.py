from __future__ import annotations

import argparse
import csv
import json
import random
import statistics
import sys
from dataclasses import dataclass
from html import escape
from pathlib import Path
from typing import Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config import DATA_DIR


@dataclass(frozen=True)
class EventType:
    code: str
    label: str
    weight: float
    category: str


@dataclass(frozen=True)
class NodeProfile:
    transient_start: int | None = None
    transient_end: int | None = None
    transient_tail_end: int | None = None
    malicious_warmup_start: int | None = None
    malicious_burst_start: int | None = None


EVENT_TYPES: tuple[EventType, ...] = (
    EventType("auth_strong_failure", "强认证失败", 0.24, "认证执行事件"),
    EventType("auth_fast_failure", "快速认证失败", 0.14, "认证执行事件"),
    EventType("auth_context_conflict", "上下文不一致", 0.10, "认证执行事件"),
    EventType("comm_content_conflict", "通信内容冲突", 0.18, "局部通信异常事件"),
    EventType("comm_high_frequency", "异常高频发送", 0.12, "局部通信异常事件"),
    EventType("comm_coop_mismatch", "协同行为失配", 0.10, "局部通信异常事件"),
)

EVENT_INDEX = {item.code: item for item in EVENT_TYPES}
ARCHETYPES = ("normal", "transient", "malicious")
TRANSIENT_BURST_START = 12
TRANSIENT_BURST_END = 16
MALICIOUS_WARMUP_START = 5
MALICIOUS_BURST_START = 8


def clamp(value: float, lower: float = 0.0, upper: float = 1.0) -> float:
    return max(lower, min(upper, value))


def summarize(values: list[float]) -> dict[str, float]:
    if not values:
        return {"avg": 0.0, "min": 0.0, "max": 0.0}
    return {
        "avg": round(statistics.mean(values), 4),
        "min": round(min(values), 4),
        "max": round(max(values), 4),
    }


def avg_or_none(values: list[int]) -> float | None:
    if not values:
        return None
    return round(statistics.mean(values), 3)


def state_of(score: float, theta_normal: float, theta_high_risk: float) -> str:
    if score >= theta_normal:
        return "normal"
    if score > theta_high_risk:
        return "attention"
    return "high_risk"


def maybe_add(events: dict[str, float], key: str, value: float) -> None:
    if value > 0:
        events[key] = round(clamp(value), 4)


def build_node_profile(archetype: str, rng: random.Random) -> NodeProfile:
    if archetype == "transient":
        start = rng.randint(10, 14)
        duration = rng.randint(4, 6)
        end = start + duration - 1
        tail_end = end + rng.randint(2, 4)
        return NodeProfile(transient_start=start, transient_end=end, transient_tail_end=tail_end)
    if archetype == "malicious":
        warmup_start = MALICIOUS_WARMUP_START + rng.randint(-1, 1)
        burst_start = MALICIOUS_BURST_START + rng.randint(-1, 1)
        if burst_start <= warmup_start:
            burst_start = warmup_start + 2
        return NodeProfile(
            malicious_warmup_start=warmup_start,
            malicious_burst_start=burst_start,
        )
    return NodeProfile()


def burst_scale(cycle: int, start: int, end: int) -> float:
    if end <= start:
        return 1.0
    progress = (cycle - start) / (end - start)
    distance = abs(progress - 0.5) / 0.5
    return 0.68 + 0.32 * (1.0 - distance)


def normal_events(cycle: int, rng: random.Random, profile: NodeProfile) -> dict[str, float]:
    events: dict[str, float] = {}
    if cycle in (9, 24, 33):
        maybe_add(events, "comm_high_frequency", rng.uniform(0.04, 0.08))
    if cycle == 18:
        maybe_add(events, "auth_fast_failure", rng.uniform(0.03, 0.07))
    if rng.random() < 0.08:
        maybe_add(events, "comm_coop_mismatch", rng.uniform(0.02, 0.05))
    return events


def transient_events(cycle: int, rng: random.Random, profile: NodeProfile) -> dict[str, float]:
    events: dict[str, float] = {}
    start = profile.transient_start or TRANSIENT_BURST_START
    end = profile.transient_end or TRANSIENT_BURST_END
    tail_end = profile.transient_tail_end or (end + 2)
    if start <= cycle <= end:
        scale = burst_scale(cycle, start, end)
        maybe_add(events, "comm_content_conflict", rng.uniform(0.14, 0.22) * scale)
        maybe_add(events, "comm_high_frequency", rng.uniform(0.10, 0.16) * scale)
        if cycle in (start + 1, end - 1):
            maybe_add(events, "auth_context_conflict", rng.uniform(0.08, 0.14) * scale)
        if cycle == start + ((end - start) // 2):
            maybe_add(events, "comm_coop_mismatch", rng.uniform(0.06, 0.10) * scale)
    elif end < cycle <= tail_end:
        tail_scale = (tail_end - cycle + 1) / max(tail_end - end, 1)
        maybe_add(events, "comm_high_frequency", rng.uniform(0.02, 0.05) * tail_scale)
        if rng.random() < 0.45:
            maybe_add(events, "comm_coop_mismatch", rng.uniform(0.01, 0.03) * tail_scale)
    elif cycle in (7, 28):
        maybe_add(events, "comm_high_frequency", rng.uniform(0.05, 0.09))
    return events


def malicious_events(cycle: int, rng: random.Random, profile: NodeProfile) -> dict[str, float]:
    events: dict[str, float] = {}
    warmup_start = profile.malicious_warmup_start or MALICIOUS_WARMUP_START
    burst_start = profile.malicious_burst_start or MALICIOUS_BURST_START
    if warmup_start <= cycle < burst_start:
        maybe_add(events, "comm_high_frequency", rng.uniform(0.06, 0.10))
        if cycle >= warmup_start + 1:
            maybe_add(events, "comm_content_conflict", rng.uniform(0.04, 0.08))
    elif cycle >= burst_start:
        maybe_add(events, "comm_content_conflict", rng.uniform(0.16, 0.24))
        maybe_add(events, "comm_high_frequency", rng.uniform(0.18, 0.26))
        maybe_add(events, "comm_coop_mismatch", rng.uniform(0.10, 0.18))
        if cycle % 2 == 0:
            maybe_add(events, "auth_fast_failure", rng.uniform(0.10, 0.18))
        if cycle % 4 == 0:
            maybe_add(events, "auth_strong_failure", rng.uniform(0.12, 0.20))
        if cycle % 5 == 0:
            maybe_add(events, "auth_context_conflict", rng.uniform(0.08, 0.14))
    return events


def events_for(archetype: str, cycle: int, rng: random.Random, profile: NodeProfile) -> dict[str, float]:
    if archetype == "normal":
        return normal_events(cycle, rng, profile)
    if archetype == "transient":
        return transient_events(cycle, rng, profile)
    if archetype == "malicious":
        return malicious_events(cycle, rng, profile)
    raise ValueError(f"unsupported archetype: {archetype}")


def calculate_penalty(events: dict[str, float]) -> float:
    total = 0.0
    for key, strength in events.items():
        total += EVENT_INDEX[key].weight * strength
    return round(total, 4)


def simulate_node(
    archetype: str,
    node_id: str,
    cycles: int,
    r0: float,
    recovery_alpha: float,
    theta_normal: float,
    theta_high_risk: float,
    seed: int,
) -> list[dict[str, Any]]:
    rng = random.Random(seed)
    profile = build_node_profile(archetype, rng)
    score = r0
    records: list[dict[str, Any]] = []
    governance_active = False
    governance_trigger_cycle: int | None = None
    governance_trigger_score: float | None = None
    for cycle in range(1, cycles + 1):
        if governance_active:
            records.append(
                {
                    "archetype": archetype,
                    "node_id": node_id,
                    "cycle": cycle,
                    "score_before": round(score, 4),
                    "penalty": 0.0,
                    "recovery": 0.0,
                    "score_after": round(score, 4),
                    "state": "governed",
                    "events": {},
                    "governance_triggered": False,
                    "governance_active": True,
                    "governance_trigger_cycle": governance_trigger_cycle,
                    "governance_trigger_score": governance_trigger_score,
                }
            )
            continue

        events = events_for(archetype, cycle, rng, profile)
        penalty = calculate_penalty(events)
        if events:
            next_score = clamp(score - penalty)
            recovery = 0.0
        else:
            recovery = round(recovery_alpha * (1.0 - score), 4)
            next_score = clamp(score + recovery)
        if next_score <= theta_high_risk:
            next_score = theta_high_risk
        next_state = state_of(next_score, theta_normal, theta_high_risk)
        governance_triggered = next_state == "high_risk"
        if governance_triggered:
            governance_trigger_cycle = cycle
            governance_trigger_score = round(next_score, 4)
        record = {
            "archetype": archetype,
            "node_id": node_id,
            "cycle": cycle,
            "score_before": round(score, 4),
            "penalty": penalty,
            "recovery": recovery,
            "score_after": round(next_score, 4),
            "state": next_state,
            "events": events,
            "governance_triggered": governance_triggered,
            "governance_active": governance_triggered,
            "governance_trigger_cycle": governance_trigger_cycle,
            "governance_trigger_score": governance_trigger_score,
        }
        records.append(record)
        score = next_score
        if governance_triggered:
            governance_active = True
    return records


def first_cycle(records: list[dict[str, Any]], state: str) -> int | None:
    for item in records:
        if item["state"] == state:
            return int(item["cycle"])
    return None


def recovery_cycle(records: list[dict[str, Any]], theta_normal: float) -> int | None:
    for item in records:
        cycle = int(item["cycle"])
        if cycle <= TRANSIENT_BURST_END:
            continue
        if float(item["score_after"]) >= theta_normal:
            return cycle
    return None


def summarize_archetype(records: list[dict[str, Any]], theta_normal: float) -> dict[str, Any]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in records:
        grouped.setdefault(item["node_id"], []).append(item)

    final_scores: list[float] = []
    min_scores: list[float] = []
    attention_cycles: list[int] = []
    high_risk_cycles: list[int] = []
    recovery_cycles: list[int] = []
    governance_cycles: list[int] = []
    governance_scores: list[float] = []

    for node_records in grouped.values():
        final_scores.append(float(node_records[-1]["score_after"]))
        min_scores.append(min(float(item["score_after"]) for item in node_records))
        attention_cycle = first_cycle(node_records, "attention")
        if attention_cycle is not None:
            attention_cycles.append(attention_cycle)
        high_risk_cycle = first_cycle(node_records, "high_risk")
        if high_risk_cycle is not None:
            high_risk_cycles.append(high_risk_cycle)
        for item in node_records:
            if item["governance_triggered"]:
                governance_cycles.append(int(item["cycle"]))
                governance_scores.append(float(item["score_after"]))
                break
        if node_records[0]["archetype"] == "transient":
            recovered = recovery_cycle(node_records, theta_normal)
            if recovered is not None:
                recovery_cycles.append(recovered)

    cycles = sorted({int(item["cycle"]) for item in records})
    curve_by_cycle: list[dict[str, Any]] = []
    for cycle in cycles:
        cycle_records = [item for item in records if int(item["cycle"]) == cycle]
        curve_by_cycle.append(
            {
                "cycle": cycle,
                "avg_score": round(statistics.mean(float(item["score_after"]) for item in cycle_records), 4),
                "min_score": round(min(float(item["score_after"]) for item in cycle_records), 4),
                "max_score": round(max(float(item["score_after"]) for item in cycle_records), 4),
                "normal_count": sum(1 for item in cycle_records if item["state"] == "normal"),
                "attention_count": sum(1 for item in cycle_records if item["state"] == "attention"),
                "high_risk_count": sum(1 for item in cycle_records if item["state"] == "high_risk"),
                "governed_count": sum(1 for item in cycle_records if item["state"] == "governed"),
            }
        )

    return {
        "nodes": len(grouped),
        "final_score": summarize(final_scores),
        "min_score": summarize(min_scores),
        "avg_first_attention_cycle": avg_or_none(attention_cycles),
        "avg_first_high_risk_cycle": avg_or_none(high_risk_cycles),
        "avg_governance_trigger_cycle": avg_or_none(governance_cycles),
        "avg_governance_trigger_score": round(statistics.mean(governance_scores), 4) if governance_scores else None,
        "avg_recovery_cycle_to_normal": avg_or_none(recovery_cycles),
        "curve_by_cycle": curve_by_cycle,
    }


def write_curves_csv(path: Path, records: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "archetype",
                "node_id",
                "cycle",
                "score_before",
                "penalty",
                "recovery",
                "score_after",
                "state",
                "governance_triggered",
                "governance_active",
                "governance_trigger_cycle",
                "governance_trigger_score",
                "events_json",
            ],
        )
        writer.writeheader()
        for item in records:
            row = dict(item)
            row["events_json"] = json.dumps(item["events"], ensure_ascii=False, sort_keys=True)
            row.pop("events")
            writer.writerow(row)


def svg_polyline_points(
    curve: list[dict[str, Any]],
    chart_left: float,
    chart_top: float,
    chart_width: float,
    chart_height: float,
    cycles: int,
) -> str:
    points: list[str] = []
    for item in curve:
        cycle = int(item["cycle"])
        score = float(item["avg_score"])
        x = chart_left + ((cycle - 1) / max(cycles - 1, 1)) * chart_width
        y = chart_top + (1.0 - score) * chart_height
        points.append(f"{x:.2f},{y:.2f}")
    return " ".join(points)


def svg_y_for_score(score: float, chart_top: float, chart_height: float) -> float:
    return chart_top + (1.0 - score) * chart_height


def write_curve_plot(summary: dict[str, Any], output_path: Path) -> None:
    params = summary["parameters"]
    cycles = int(params["cycles"])
    theta_normal = float(params["theta_normal"])
    theta_high_risk = float(params["theta_high_risk"])

    width = 960
    height = 560
    chart_left = 90
    chart_top = 50
    chart_width = 780
    chart_height = 390
    chart_right = chart_left + chart_width
    chart_bottom = chart_top + chart_height

    colors = {
        "normal": "#2f7d32",
        "transient": "#c98512",
        "malicious": "#c0392b",
    }
    labels = {
        "normal": "Normal",
        "transient": "Transient",
        "malicious": "Malicious",
    }

    normal_y = svg_y_for_score(theta_normal, chart_top, chart_height)
    high_risk_y = svg_y_for_score(theta_high_risk, chart_top, chart_height)

    svg_parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#fcfcfd"/>',
        '<text x="90" y="28" font-size="24" font-family="Segoe UI, Arial, sans-serif" fill="#1f2937">'
        'Reputation Evolution and Governance Trigger</text>',
        '<text x="90" y="462" font-size="15" font-family="Segoe UI, Arial, sans-serif" fill="#4b5563">Cycle</text>',
        '<text x="18" y="48" font-size="15" font-family="Segoe UI, Arial, sans-serif" fill="#4b5563" '
        'transform="rotate(-90 18 48)">Reputation Score</text>',
    ]

    svg_parts.append(
        f'<rect x="{chart_left}" y="{chart_top}" width="{chart_width}" height="{normal_y - chart_top:.2f}" '
        'fill="#edf7ed" stroke="none"/>'
    )
    svg_parts.append(
        f'<rect x="{chart_left}" y="{normal_y:.2f}" width="{chart_width}" height="{high_risk_y - normal_y:.2f}" '
        'fill="#fff5e8" stroke="none"/>'
    )
    svg_parts.append(
        f'<rect x="{chart_left}" y="{high_risk_y:.2f}" width="{chart_width}" height="{chart_bottom - high_risk_y:.2f}" '
        'fill="#fdecec" stroke="none"/>'
    )
    svg_parts.append(
        f'<text x="{chart_left + 10}" y="{chart_top + 20}" font-size="12" '
        'font-family="Segoe UI, Arial, sans-serif" fill="#3f6212">Normal Zone</text>'
    )
    svg_parts.append(
        f'<text x="{chart_left + 10}" y="{normal_y + 20:.2f}" font-size="12" '
        'font-family="Segoe UI, Arial, sans-serif" fill="#b45309">Attention Zone</text>'
    )
    svg_parts.append(
        f'<text x="{chart_left + 10}" y="{high_risk_y + 20:.2f}" font-size="12" '
        'font-family="Segoe UI, Arial, sans-serif" fill="#b91c1c">High-Risk Zone</text>'
    )

    for tick in range(0, 11):
        score = tick / 10
        y = svg_y_for_score(score, chart_top, chart_height)
        svg_parts.append(
            f'<line x1="{chart_left}" y1="{y:.2f}" x2="{chart_right}" y2="{y:.2f}" '
            'stroke="#e5e7eb" stroke-width="1"/>'
        )
        svg_parts.append(
            f'<text x="{chart_left - 12}" y="{y + 5:.2f}" text-anchor="end" '
            'font-size="12" font-family="Segoe UI, Arial, sans-serif" fill="#6b7280">'
            f"{score:.1f}</text>"
        )

    x_tick_step = 5 if cycles > 10 else 1
    for cycle in range(1, cycles + 1):
        if cycle != 1 and cycle != cycles and cycle % x_tick_step != 0:
            continue
        x = chart_left + ((cycle - 1) / max(cycles - 1, 1)) * chart_width
        svg_parts.append(
            f'<line x1="{x:.2f}" y1="{chart_top}" x2="{x:.2f}" y2="{chart_bottom}" '
            'stroke="#f0f2f5" stroke-width="1"/>'
        )
        svg_parts.append(
            f'<text x="{x:.2f}" y="{chart_bottom + 22}" text-anchor="middle" '
            'font-size="12" font-family="Segoe UI, Arial, sans-serif" fill="#6b7280">'
            f"{cycle}</text>"
        )

    svg_parts.append(
        f'<rect x="{chart_left}" y="{chart_top}" width="{chart_width}" height="{chart_height}" '
        'fill="none" stroke="#9ca3af" stroke-width="1.5"/>'
    )

    svg_parts.append(
        f'<line x1="{chart_left}" y1="{normal_y:.2f}" x2="{chart_right}" y2="{normal_y:.2f}" '
        'stroke="#2563eb" stroke-width="1.5" stroke-dasharray="7 5"/>'
    )
    svg_parts.append(
        f'<line x1="{chart_left}" y1="{high_risk_y:.2f}" x2="{chart_right}" y2="{high_risk_y:.2f}" '
        'stroke="#7c3aed" stroke-width="1.5" stroke-dasharray="7 5"/>'
    )
    svg_parts.append(
        f'<text x="{chart_right - 6}" y="{normal_y - 8:.2f}" text-anchor="end" '
        'font-size="12" font-family="Segoe UI, Arial, sans-serif" fill="#2563eb">'
        f"theta1 = {theta_normal:.2f}</text>"
    )
    svg_parts.append(
        f'<text x="{chart_right - 6}" y="{high_risk_y - 8:.2f}" text-anchor="end" '
        'font-size="12" font-family="Segoe UI, Arial, sans-serif" fill="#7c3aed">'
        f"theta2 = {theta_high_risk:.2f}</text>"
    )

    for archetype in ARCHETYPES:
        curve = summary["archetypes"][archetype]["curve_by_cycle"]
        points = svg_polyline_points(curve, chart_left, chart_top, chart_width, chart_height, cycles)
        color = colors[archetype]
        svg_parts.append(
            f'<polyline points="{points}" fill="none" stroke="{color}" stroke-width="3" '
            'stroke-linecap="round" stroke-linejoin="round"/>'
        )
        last_score = float(curve[-1]["avg_score"])
        last_y = svg_y_for_score(last_score, chart_top, chart_height)
        svg_parts.append(f'<circle cx="{chart_right:.2f}" cy="{last_y:.2f}" r="4" fill="{color}"/>')
        svg_parts.append(
            f'<text x="{chart_right + 12}" y="{last_y + 4:.2f}" font-size="13" '
            'font-family="Segoe UI, Arial, sans-serif" fill="#374151">'
            f"{escape(labels[archetype])}</text>"
        )
        trigger_cycle = summary["archetypes"][archetype].get("avg_governance_trigger_cycle")
        trigger_score = summary["archetypes"][archetype].get("avg_governance_trigger_score")
        if trigger_cycle is not None and trigger_score is not None:
            trigger_x = chart_left + ((float(trigger_cycle) - 1) / max(cycles - 1, 1)) * chart_width
            trigger_y = svg_y_for_score(float(trigger_score), chart_top, chart_height)
            svg_parts.append(
                f'<line x1="{trigger_x:.2f}" y1="{chart_top}" x2="{trigger_x:.2f}" y2="{chart_bottom}" '
                f'stroke="{color}" stroke-width="1.5" stroke-dasharray="5 4" opacity="0.9"/>'
            )
            svg_parts.append(
                f'<circle cx="{trigger_x:.2f}" cy="{trigger_y:.2f}" r="6" fill="{color}" stroke="#ffffff" stroke-width="2"/>'
            )
            svg_parts.append(
                f'<text x="{trigger_x + 10:.2f}" y="{trigger_y - 10:.2f}" font-size="12" '
                'font-family="Segoe UI, Arial, sans-serif" fill="#374151">'
                'Governance Trigger</text>'
            )

    legend_y = 495
    legend_items = [
        ("Normal", colors["normal"], False),
        ("Transient", colors["transient"], False),
        ("Malicious", colors["malicious"], False),
        ("theta1", "#2563eb", True),
        ("theta2", "#7c3aed", True),
    ]
    for index, (label, color, dashed) in enumerate(legend_items):
        x = 90 + index * 150
        dash = ' stroke-dasharray="7 5"' if dashed else ""
        svg_parts.append(
            f'<line x1="{x}" y1="{legend_y}" x2="{x + 28}" y2="{legend_y}" '
            f'stroke="{color}" stroke-width="3"{dash}/>'
        )
        svg_parts.append(
            f'<text x="{x + 36}" y="{legend_y + 4}" font-size="13" '
            'font-family="Segoe UI, Arial, sans-serif" fill="#374151">'
            f"{escape(label)}</text>"
        )

    svg_parts.append("</svg>")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text("\n".join(svg_parts), encoding="utf-8")


def build_summary(
    all_records: list[dict[str, Any]],
    cycles: int,
    nodes_per_type: int,
    r0: float,
    recovery_alpha: float,
    theta_normal: float,
    theta_high_risk: float,
    seed: int,
) -> dict[str, Any]:
    summary: dict[str, Any] = {
        "experiment": "reputation_evolution_simulation",
        "parameters": {
            "cycles": cycles,
            "nodes_per_type": nodes_per_type,
            "initial_reputation": r0,
            "recovery_alpha": recovery_alpha,
            "theta_normal": theta_normal,
            "theta_high_risk": theta_high_risk,
            "seed": seed,
            "transient_burst_window": [TRANSIENT_BURST_START, TRANSIENT_BURST_END],
            "malicious_warmup_start": MALICIOUS_WARMUP_START,
            "malicious_burst_start": MALICIOUS_BURST_START,
        },
        "event_weights": [
            {
                "code": item.code,
                "label": item.label,
                "category": item.category,
                "weight": item.weight,
            }
            for item in EVENT_TYPES
        ],
        "archetypes": {},
    }

    for archetype in ARCHETYPES:
        archetype_records = [item for item in all_records if item["archetype"] == archetype]
        summary["archetypes"][archetype] = summarize_archetype(archetype_records, theta_normal)
    return summary


def print_report(summary: dict[str, Any], summary_path: Path, curves_path: Path, plot_path: Path) -> None:
    params = summary["parameters"]
    print("\n========== 信誉状态演化仿真实验 ==========")
    print(f"周期数: {params['cycles']}")
    print(f"每类节点数: {params['nodes_per_type']}")
    print(f"初始信誉值: {params['initial_reputation']}")
    print(f"恢复系数 alpha: {params['recovery_alpha']}")
    print(f"正常阈值 theta1: {params['theta_normal']}")
    print(f"高风险阈值 theta2: {params['theta_high_risk']}")
    print(f"瞬态异常窗口: {params['transient_burst_window'][0]}-{params['transient_burst_window'][1]}")
    print(f"持续恶意开始周期: {params['malicious_burst_start']}")

    print("\n事件类型与权重:")
    for item in summary["event_weights"]:
        print(f"- {item['label']} ({item['category']}): {item['weight']}")

    print("\n三类节点仿真结果:")
    for archetype, result in summary["archetypes"].items():
        print(f"- {archetype}")
        print(
            f"  final_score(avg/min/max) = "
            f"{result['final_score']['avg']} / {result['final_score']['min']} / {result['final_score']['max']}"
        )
        print(
            f"  min_score(avg/min/max) = "
            f"{result['min_score']['avg']} / {result['min_score']['min']} / {result['min_score']['max']}"
        )
        print(f"  avg_first_attention_cycle = {result['avg_first_attention_cycle']}")
        print(f"  avg_first_high_risk_cycle = {result['avg_first_high_risk_cycle']}")
        print(f"  avg_governance_trigger_cycle = {result['avg_governance_trigger_cycle']}")
        print(f"  avg_governance_trigger_score = {result['avg_governance_trigger_score']}")
        if result["avg_recovery_cycle_to_normal"] is not None:
            print(f"  avg_recovery_cycle_to_normal = {result['avg_recovery_cycle_to_normal']}")

    print("\n输出文件:")
    print(f"- summary: {summary_path}")
    print(f"- curves: {curves_path}")
    print(f"- plot: {plot_path}")


def main() -> None:
    parser = argparse.ArgumentParser(description="第四章实验一：异常注入下的信誉状态演化仿真")
    parser.add_argument("--cycles", type=int, default=40)
    parser.add_argument("--nodes-per-type", type=int, default=20)
    parser.add_argument("--r0", type=float, default=1.0)
    parser.add_argument("--recovery-alpha", type=float, default=0.08)
    parser.add_argument("--theta-normal", type=float, default=0.70)
    parser.add_argument("--theta-high-risk", type=float, default=0.40)
    parser.add_argument("--seed", type=int, default=20260403)
    parser.add_argument(
        "--output-dir",
        default=str(DATA_DIR / "reputation_simulation"),
        help="结果输出目录，默认写入 data/reputation_simulation",
    )
    args = parser.parse_args()

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    all_records: list[dict[str, Any]] = []
    for archetype_index, archetype in enumerate(ARCHETYPES):
        for node_offset in range(args.nodes_per_type):
            node_id = f"{archetype}-{node_offset + 1:02d}"
            node_seed = args.seed + archetype_index * 1000 + node_offset
            all_records.extend(
                simulate_node(
                    archetype=archetype,
                    node_id=node_id,
                    cycles=args.cycles,
                    r0=args.r0,
                    recovery_alpha=args.recovery_alpha,
                    theta_normal=args.theta_normal,
                    theta_high_risk=args.theta_high_risk,
                    seed=node_seed,
                )
            )

    summary = build_summary(
        all_records=all_records,
        cycles=args.cycles,
        nodes_per_type=args.nodes_per_type,
        r0=args.r0,
        recovery_alpha=args.recovery_alpha,
        theta_normal=args.theta_normal,
        theta_high_risk=args.theta_high_risk,
        seed=args.seed,
    )

    summary_path = output_dir / "summary.json"
    curves_path = output_dir / "curves.csv"
    plot_path = output_dir / "reputation_curves.svg"
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    write_curves_csv(curves_path, all_records)
    write_curve_plot(summary, plot_path)
    print_report(summary, summary_path, curves_path, plot_path)


if __name__ == "__main__":
    main()
