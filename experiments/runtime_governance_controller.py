from __future__ import annotations

import argparse
import copy
import json
import sys
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

import requests

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from config import HTTP_TIMEOUT, RSU_URL, TPM_MODE
from experiments.common import append_jsonl, make_run_dir, write_csv, write_json
from experiments.reputation import ReputationConfig, state_of, update_reputation
from fast_auth_protocol import execute_fast_auth
from register_protocol import execute_register
from strong_auth_protocol import execute_strong_auth
from trace_revoke_protocol import request_trace_and_revoke
from vehicle_agent import VehicleAgent
from state_store import now_iso

DEFAULT_OUTPUT_ROOT = PROJECT_ROOT / "outputs" / "runtime_governance"

PENALTIES = {
    "auth_strong_failure": 0.24,
    "auth_fast_failure": 0.14,
    "auth_context_conflict": 0.10,
    "comm_content_conflict": 0.18,
    "comm_high_frequency": 0.12,
    "comm_coop_mismatch": 0.10,
}

BEHAVIOR_PLANS: dict[str, list[dict[str, int]]] = {
    "normal": [
        {},
        {},
        {"comm_high_frequency": 1},
        {},
        {},
        {},
        {},
        {},
    ],
    "mild_malicious": [
        {"comm_high_frequency": 1},
        {"comm_content_conflict": 1},
        {},
        {},
        {},
        {},
        {},
        {},
    ],
    "malicious": [
        {"comm_high_frequency": 1},
        {"comm_high_frequency": 1, "comm_content_conflict": 1},
        {"comm_high_frequency": 1, "comm_content_conflict": 1, "auth_context_conflict": 1},
        {"comm_high_frequency": 1, "comm_content_conflict": 1, "comm_coop_mismatch": 1},
        {"comm_high_frequency": 1, "comm_content_conflict": 1, "comm_coop_mismatch": 1},
        {"comm_high_frequency": 1, "comm_content_conflict": 1},
        {"comm_high_frequency": 1, "comm_content_conflict": 1},
        {"comm_high_frequency": 1, "comm_content_conflict": 1},
    ],
}

ROLE_LABELS = {
    "normal": "正常节点",
    "mild_malicious": "暂态异常节点",
    "malicious": "恶意节点",
}

LEVEL_LABELS = {
    "L_H": "高信誉",
    "L_M": "关注",
    "L_L": "高风险",
}

PLOT_COLORS = {
    "normal": "#2e7d32",
    "mild_malicious": "#f39c12",
    "malicious": "#c0392b",
}


@dataclass
class ManagedNode:
    role: str
    vehicle_id: str
    behavior_label: str
    agent: VehicleAgent
    rho: float
    level: str
    initial_strong_result: dict[str, Any] | None = None
    trigger_round: int | None = None
    trace_result: dict[str, Any] | None = None
    last_fast_result: dict[str, Any] | None = None
    same_cycle_fast_result: dict[str, Any] | None = None
    stale_token_fast_result: dict[str, Any] | None = None
    next_cycle_strong_result: dict[str, Any] | None = None
    next_cycle_fast_result: dict[str, Any] | None = None
    token_snapshot_before_revoke: dict[str, Any] | None = None
    tpm_mode: str | None = None
    rho_curve: list[dict[str, Any]] = field(default_factory=list)

    @property
    def is_revoked(self) -> bool:
        return bool(self.trace_result and self.trace_result.get("ok"))


def runtime_state() -> dict[str, Any]:
    resp = requests.get(f"{RSU_URL}/admin/runtime-state", timeout=HTTP_TIMEOUT)
    resp.raise_for_status()
    return resp.json()


def reset_runtime(version: int, auth_cycle: int) -> dict[str, Any]:
    resp = requests.post(
        f"{RSU_URL}/admin/reset-runtime",
        json={"version": version, "auth_cycle": auth_cycle, "clear_revocations": True},
        timeout=HTTP_TIMEOUT,
    )
    resp.raise_for_status()
    return resp.json()


def advance_auth_cycle() -> dict[str, Any]:
    resp = requests.post(f"{RSU_URL}/admin/advance-cycle", json={}, timeout=HTTP_TIMEOUT)
    resp.raise_for_status()
    return resp.json()


def build_reputation_config(args: argparse.Namespace) -> ReputationConfig:
    return ReputationConfig(
        initial_rho=args.initial_rho,
        theta_high=args.theta_high,
        theta_low=args.theta_low,
        recovery_alpha=args.recovery_alpha,
        penalties=PENALTIES,
    )


def planned_events(label: str, round_index: int) -> dict[str, int]:
    plan = BEHAVIOR_PLANS[label]
    if round_index <= len(plan):
        return dict(plan[round_index - 1])
    return dict(plan[-1]) if label == "malicious" else {}


def augment_events(base_events: dict[str, int], auth_result: dict[str, Any]) -> dict[str, int]:
    events = dict(base_events)
    if auth_result.get("ok"):
        return events
    events["auth_fast_failure"] = events.get("auth_fast_failure", 0) + 1
    if auth_result.get("reason") in {
        "version-mismatch",
        "domain-mismatch",
        "token-id-mismatch",
        "event-id-mismatch",
        "auth-cycle-mismatch",
        "auth-cycle-stale",
    }:
        events["auth_context_conflict"] = events.get("auth_context_conflict", 0) + 1
    return events


def persist_vehicle_role(node: ManagedNode) -> None:
    state = node.agent.load_state()
    state["runtime_role"] = node.role
    state["behavior_label"] = node.behavior_label
    state["runtime_governance_enabled"] = True
    node.agent.save_state(state)


def capture_token(agent: VehicleAgent) -> dict[str, Any] | None:
    state = agent.load_state()
    token = state.get("token")
    if not token:
        return None
    return copy.deepcopy(token)


def write_timeline(path: Path, record: dict[str, Any]) -> None:
    append_jsonl(path, record)


def read_jsonl_records(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    records: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            records.append(json.loads(line))
    return records


def stage_record(
    *,
    stage: str,
    node: ManagedNode | None,
    runtime: dict[str, Any],
    payload: dict[str, Any],
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "timestamp": now_iso(),
        "stage": stage,
        "runtime_version": runtime.get("version"),
        "runtime_auth_cycle": runtime.get("auth_cycle"),
        "runtime_revoked_tags": runtime.get("revoked_tags"),
    }
    if node is not None:
        record.update(
            {
                "vehicle_id": node.vehicle_id,
                "role": node.role,
                "behavior_label": node.behavior_label,
                "rho": round(node.rho, 4),
                "level": node.level,
                "tpm_mode": node.tpm_mode,
            }
        )
    record.update(payload)
    return record


def record_reputation_point(
    node: ManagedNode,
    *,
    step_index: int,
    stage: str,
    governance_triggered: bool = False,
    note: str | None = None,
) -> None:
    node.rho_curve.append(
        {
            "vehicle_id": node.vehicle_id,
            "role": node.role,
            "behavior_label": node.behavior_label,
            "step_index": step_index,
            "stage": stage,
            "rho": round(node.rho, 4),
            "level": node.level,
            "level_label": LEVEL_LABELS.get(node.level, node.level),
            "governance_triggered": governance_triggered,
            "note": note or "",
        }
    )


def run_initial_setup(node: ManagedNode, timeline_path: Path) -> None:
    persist_vehicle_role(node)
    register_result = execute_register(node.agent)
    node.tpm_mode = register_result.get("tpm_mode")
    write_timeline(
        timeline_path,
        stage_record(stage="register", node=node, runtime=runtime_state(), payload=register_result),
    )
    strong_result = execute_strong_auth(node.agent)
    node.initial_strong_result = strong_result
    node.token_snapshot_before_revoke = capture_token(node.agent)
    write_timeline(
        timeline_path,
        stage_record(stage="initial_strong_auth", node=node, runtime=runtime_state(), payload=strong_result),
    )
    record_reputation_point(node, step_index=0, stage="initial_strong_auth", note="完成初始强认证")


def apply_reputation(node: ManagedNode, events: dict[str, int]) -> dict[str, Any]:
    config = node.agent.load_state().get("runtime_reputation_config")
    if not config:
        raise RuntimeError("runtime reputation config missing in vehicle state")
    reputation_config = ReputationConfig(
        initial_rho=float(config["initial_rho"]),
        theta_high=float(config["theta_high"]),
        theta_low=float(config["theta_low"]),
        recovery_alpha=float(config["recovery_alpha"]),
        penalties={str(key): float(value) for key, value in config["penalties"].items()},
    )
    rho_before = node.rho
    rep = update_reputation(node.rho, events, reputation_config)
    node.rho = float(rep["rho_after"])
    node.level = str(rep["level_after"])
    return {
        "rho_before": round(rho_before, 4),
        "rho_after": round(node.rho, 4),
        "penalty": rep["penalty"],
        "recovery": rep["recovery"],
        "level_after": node.level,
        "level_after_label": LEVEL_LABELS.get(node.level, node.level),
        "event_summary": events,
    }


def stash_reputation_config(node: ManagedNode, config: ReputationConfig) -> None:
    state = node.agent.load_state()
    state["runtime_reputation_config"] = {
        "initial_rho": config.initial_rho,
        "theta_high": config.theta_high,
        "theta_low": config.theta_low,
        "recovery_alpha": config.recovery_alpha,
        "penalties": config.penalties,
    }
    node.agent.save_state(state)


def run_fast_round(node: ManagedNode, round_index: int, timeline_path: Path) -> bool:
    auth_result = execute_fast_auth(node.agent)
    node.last_fast_result = auth_result
    events = augment_events(planned_events(node.behavior_label, round_index), auth_result)
    reputation = apply_reputation(node, events)
    triggered = node.trigger_round is None and node.level == "L_L"
    record_reputation_point(
        node,
        step_index=round_index,
        stage=f"fast_round_{round_index}",
        governance_triggered=triggered,
        note="快速认证后更新信誉积分",
    )
    trace_payload: dict[str, Any] = {}
    if triggered:
        node.trigger_round = round_index
        node.token_snapshot_before_revoke = capture_token(node.agent)
        state = node.agent.load_state()
        event_id = str(state.get("last_event_id", "")).strip()
        if not event_id:
            raise RuntimeError(f"missing last_event_id for {node.vehicle_id}")
        node.trace_result = request_trace_and_revoke(event_id)
        trace_payload = {
            "governance_triggered": True,
            "trace_result": node.trace_result,
            "trigger_event_id": event_id,
        }
    payload = {
        "fast_round": round_index,
        "fast_auth": auth_result,
        "reputation": reputation,
        "governance_triggered": triggered,
        **trace_payload,
    }
    write_timeline(
        timeline_path,
        stage_record(stage="runtime_fast_auth", node=node, runtime=runtime_state(), payload=payload),
    )
    return triggered


def write_reputation_curve_csv(path: Path, nodes: list[ManagedNode]) -> None:
    rows: list[dict[str, Any]] = []
    for node in nodes:
        rows.extend(node.rho_curve)
    write_csv(
        path,
        rows,
        [
            "vehicle_id",
            "role",
            "behavior_label",
            "step_index",
            "stage",
            "rho",
            "level",
            "level_label",
            "governance_triggered",
            "note",
        ],
    )


def _configure_chinese_plotting() -> None:
    import matplotlib.pyplot as plt

    plt.rcParams["font.family"] = ["Times New Roman", "SimSun", "STSong", "serif"]
    plt.rcParams["axes.unicode_minus"] = False
    plt.rcParams["mathtext.fontset"] = "stix"
    plt.rcParams["mathtext.default"] = "regular"
    plt.rcParams["svg.fonttype"] = "none"


def _font(size: float, *, bold: bool = True):
    from matplotlib.font_manager import FontProperties

    return FontProperties(
        family=["Times New Roman", "SimSun", "STSong", "serif"],
        weight="bold" if bold else "normal",
        size=size,
    )


def write_reputation_curve_figure(path: Path, nodes: list[ManagedNode], theta_high: float, theta_low: float) -> None:
    try:
        import matplotlib.pyplot as plt
        from matplotlib.lines import Line2D
        from matplotlib.offsetbox import AnchoredOffsetbox, DrawingArea, HPacker, TextArea, VPacker
    except ModuleNotFoundError:
        lines = [
            '<?xml version="1.0" encoding="UTF-8"?>',
            '<svg xmlns="http://www.w3.org/2000/svg" width="960" height="540" viewBox="0 0 960 540">',
            '<rect width="100%" height="100%" fill="#ffffff"/>',
            '<text x="60" y="60" font-size="28" fill="#1f2937">运行期信誉曲线图需要 matplotlib</text>',
            '<text x="60" y="110" font-size="18" fill="#4b5563">请在 iov_tpm 环境中重新运行，以导出论文版 SVG 图。</text>',
            '</svg>',
        ]
        path.write_text("\n".join(lines), encoding="utf-8")
        return

    _configure_chinese_plotting()
    axis_font = _font(20)
    tick_font = _font(16)
    legend_font = _font(15)
    note_font = _font(13)
    legend_entries: list[tuple[str, str]] = []

    fig, ax = plt.subplots(figsize=(12.8, 7.2), layout="constrained")
    fig.patch.set_facecolor("#fcfcfb")
    ax.set_facecolor("#fcfcfb")

    max_step = max(
        (max(int(item["step_index"]) for item in node.rho_curve if int(item["step_index"]) >= 1) for node in nodes if node.rho_curve),
        default=1,
    )
    trigger_step = None

    for node in nodes:
        if not node.rho_curve:
            continue
        color = PLOT_COLORS.get(node.role, "#34495e")
        label = ROLE_LABELS.get(node.role, node.role)
        points = [item for item in node.rho_curve if int(item["step_index"]) >= 1]
        if not points:
            continue
        if node.role == "malicious":
            trigger_point = next((item for item in points if item.get("governance_triggered")), None)
            if trigger_point is not None:
                trigger_step = int(trigger_point["step_index"])
                points = [item for item in points if int(item["step_index"]) <= trigger_step]

        xs = [int(item["step_index"]) for item in points]
        ys = [float(item["rho"]) for item in points]
        ax.plot(
            xs,
            ys,
            color=color,
            linewidth=3.2,
            marker="o",
            markersize=7.8,
            markerfacecolor="#fcfcfb",
            markeredgecolor=color,
            markeredgewidth=2.0,
            solid_capstyle="round",
            solid_joinstyle="round",
            zorder=4,
        )
        legend_entries.append((color, label))

        if node.role == "mild_malicious" and len(ys) >= 3:
            low_index = min(range(len(ys)), key=lambda idx: ys[idx])
            if low_index < len(ys) - 1:
                ax.annotate(
                    "恢复",
                    (xs[low_index], ys[low_index]),
                    xytext=(10, 15),
                    textcoords="offset points",
                    color=color,
                    fontproperties=note_font,
                )

        if node.role == "malicious":
            trigger_point = next((item for item in points if item.get("governance_triggered")), None)
            if trigger_point is not None:
                tx = int(trigger_point["step_index"])
                ty = float(trigger_point["rho"])
                ax.scatter([tx], [ty], color=color, s=185, marker="X", zorder=6)
                ax.axvline(tx, color=color, linestyle=(0, (5, 4)), linewidth=1.8, alpha=0.9, zorder=2)
                ax.annotate(
                    "触发追溯与撤销",
                    (tx, ty),
                    xytext=(10, -22),
                    textcoords="offset points",
                    color=color,
                    fontproperties=note_font,
                )

    if trigger_step is not None:
        ax.axvspan(trigger_step, max_step + 0.35, color="#ef4444", alpha=0.08, zorder=0)

    ax.axhline(theta_high, color="#355cde", linestyle=(0, (6, 4)), linewidth=2.0)
    ax.axhline(theta_low, color="#7a3ec8", linestyle=(0, (6, 4)), linewidth=2.0)

    ax.set_xlim(0.8, max_step + 0.35)
    ax.set_ylim(0.0, 1.02)
    ticks = list(range(1, max_step + 1))
    ax.set_xticks(ticks)
    ax.set_xticklabels([str(item) for item in ticks], fontproperties=tick_font)
    for tick in ax.get_yticklabels():
        tick.set_fontproperties(tick_font)

    ax.set_xlabel("同一强认证周期内快速认证轮次", fontproperties=axis_font)
    ax.set_ylabel("运行期信誉积分", fontproperties=axis_font)
    ax.grid(axis="y", alpha=0.18, linestyle=(0, (1.2, 3.2)), linewidth=0.9)
    ax.grid(axis="x", alpha=0.08, linestyle=(0, (1.2, 3.2)), linewidth=0.8)
    ax.spines["top"].set_visible(False)
    ax.spines["right"].set_visible(False)
    ax.spines["left"].set_color("#9ca3af")
    ax.spines["bottom"].set_color("#9ca3af")
    ax.spines["left"].set_linewidth(1.0)
    ax.spines["bottom"].set_linewidth(1.0)

    def _legend_line_area(color: str, *, dashed: bool = False) -> DrawingArea:
        area = DrawingArea(34, 16, 0, 0)
        handle = Line2D(
            [1, 31],
            [8, 8],
            color=color,
            linewidth=2.4,
            linestyle=(0, (6, 4)) if dashed else "solid",
            marker=None if dashed else "o",
            markersize=7.0,
            markerfacecolor="#fcfcfb",
            markeredgecolor=color,
            markeredgewidth=1.8,
        )
        area.add_artist(handle)
        return area

    legend_rows = []
    for color, label in legend_entries[:3]:
        legend_rows.append(
            HPacker(
                children=[
                    _legend_line_area(color),
                    TextArea(label, textprops={"fontproperties": legend_font, "color": "#111827"}),
                ],
                align="center",
                pad=0,
                sep=6,
            )
        )

    legend_rows.append(
        HPacker(
            children=[
                _legend_line_area("#355cde", dashed=True),
                TextArea("关注阈值 ", textprops={"fontproperties": legend_font, "color": "#111827"}),
                TextArea(r"$\theta_{H}=%.2f$" % theta_high, textprops={"fontsize": 15, "fontweight": "bold", "color": "#111827"}),
            ],
            align="center",
            pad=0,
            sep=4,
        )
    )
    legend_rows.append(
        HPacker(
            children=[
                _legend_line_area("#7a3ec8", dashed=True),
                TextArea("治理触发阈值 ", textprops={"fontproperties": legend_font, "color": "#111827"}),
                TextArea(r"$\theta_{L}=%.2f$" % theta_low, textprops={"fontsize": 15, "fontweight": "bold", "color": "#111827"}),
            ],
            align="center",
            pad=0,
            sep=4,
        )
    )

    legend_box = VPacker(children=legend_rows, align="left", pad=0, sep=6)
    anchored = AnchoredOffsetbox(
        loc="lower right",
        child=legend_box,
        frameon=True,
        borderpad=0.75,
        bbox_to_anchor=(0.985, 0.03),
        bbox_transform=ax.transAxes,
    )
    anchored.patch.set_facecolor("#ffffff")
    anchored.patch.set_edgecolor("#d6d3d1")
    anchored.patch.set_linewidth(0.9)
    anchored.patch.set_alpha(0.96)
    ax.add_artist(anchored)

    fig.savefig(path, format="svg", bbox_inches="tight", pad_inches=0.16)
    plt.close(fig)


def write_trace_revoke_timeline_figure(path: Path, records: list[dict[str, Any]], malicious_vehicle_id: str) -> None:
    try:
        import matplotlib.pyplot as plt
        from matplotlib.patches import FancyBboxPatch
    except ModuleNotFoundError:
        return

    _configure_chinese_plotting()
    title_font = _font(23)
    box_title_font = _font(14)
    box_text_font = _font(11)

    malicious_record = next(
        (
            record
            for record in records
            if record.get("stage") == "runtime_fast_auth"
            and record.get("vehicle_id") == malicious_vehicle_id
            and record.get("governance_triggered")
        ),
        {},
    )
    trace_result = malicious_record.get("trace_result") or {}
    revoke_version = trace_result.get("version", "t+1")
    stale_reason = None
    strong_reason = None
    for record in records:
        if record.get("vehicle_id") != malicious_vehicle_id:
            continue
        if record.get("stage") == "stale_cycle_fast_auth":
            stale_reason = (record.get("fast_auth") or {}).get("reason")
        if record.get("stage") == "next_cycle_strong_auth":
            strong_reason = record.get("reason")

    stages = [
        ("初始强认证", "获得当前周期短期票据 Tok"),
        ("同周期快速认证", "持续快速认证，异常累计，信誉下降"),
        ("治理触发", "信誉跌破阈值，触发条件追溯与撤销"),
        ("版本推进", f"撤销完成，验证侧版本推进到 {revoke_version}"),
        ("Tok 短时残留", "同周期旧 Tok 仍可完成快速认证"),
        ("下一周期强认证", "RSU 检出已撤销，拒绝签发新 Tok" if strong_reason else "下一周期进入强认证复验"),
        ("旧 Tok 跨周期复用", f"旧 Tok 因 {stale_reason or '版本/周期/上下文不匹配'} 而失败"),
    ]

    positions = [
        (0.04, 0.67),
        (0.30, 0.67),
        (0.56, 0.67),
        (0.78, 0.67),
        (0.78, 0.23),
        (0.52, 0.23),
        (0.26, 0.23),
    ]
    box_w = 0.18
    box_h = 0.18
    box_colors = ["#e0f2fe", "#dcfce7", "#fee2e2", "#ede9fe", "#fef3c7", "#fee2e2", "#e5e7eb"]

    fig, ax = plt.subplots(figsize=(14.2, 6.0), layout="constrained")
    ax.set_xlim(0, 1)
    ax.set_ylim(0, 1)
    ax.axis("off")

    for index, ((title, desc), (x, y)) in enumerate(zip(stages, positions)):
        patch = FancyBboxPatch(
            (x, y),
            box_w,
            box_h,
            boxstyle="round,pad=0.02,rounding_size=0.03",
            linewidth=1.4,
            edgecolor="#94a3b8",
            facecolor=box_colors[index],
            transform=ax.transAxes,
        )
        ax.add_patch(patch)
        ax.text(
            x + box_w / 2,
            y + box_h * 0.66,
            title,
            ha="center",
            va="center",
            fontproperties=box_title_font,
            transform=ax.transAxes,
        )
        ax.text(
            x + box_w / 2,
            y + box_h * 0.33,
            desc,
            ha="center",
            va="center",
            fontproperties=box_text_font,
            transform=ax.transAxes,
            wrap=True,
        )

    arrow_pairs = [
        ((positions[0][0] + box_w, positions[0][1] + box_h / 2), (positions[1][0], positions[1][1] + box_h / 2)),
        ((positions[1][0] + box_w, positions[1][1] + box_h / 2), (positions[2][0], positions[2][1] + box_h / 2)),
        ((positions[2][0] + box_w, positions[2][1] + box_h / 2), (positions[3][0], positions[3][1] + box_h / 2)),
        ((positions[3][0] + box_w / 2, positions[3][1]), (positions[4][0] + box_w / 2, positions[4][1] + box_h)),
        ((positions[4][0], positions[4][1] + box_h / 2), (positions[5][0] + box_w, positions[5][1] + box_h / 2)),
        ((positions[5][0], positions[5][1] + box_h / 2), (positions[6][0] + box_w, positions[6][1] + box_h / 2)),
    ]
    for start, end in arrow_pairs:
        ax.annotate(
            "",
            xy=end,
            xytext=start,
            xycoords=ax.transAxes,
            textcoords=ax.transAxes,
            arrowprops=dict(arrowstyle="->", color="#64748b", linewidth=1.8),
        )

    ax.set_title("恶意节点触发追溯与撤销后的阶段式时序图", fontproperties=title_font, pad=14)
    fig.savefig(path, format="svg", bbox_inches="tight", pad_inches=0.2)
    plt.close(fig)


def build_result_rows(nodes: list[ManagedNode]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for node in nodes:
        rows.append(
            {
                "节点类型": ROLE_LABELS.get(node.role, node.role),
                "最终ρ": round(node.rho, 4),
                "最终状态": LEVEL_LABELS.get(node.level, node.level),
                "是否触发治理": "是" if node.trigger_round is not None else "否",
                "是否完成追溯": "是" if node.trace_result and node.trace_result.get("ok") else "否",
                "是否生成撤销": "是" if node.trace_result and node.trace_result.get("revocation_tag") else "否",
                "同周期旧Tok快认": "成功" if node.same_cycle_fast_result and node.same_cycle_fast_result.get("ok") else ("未测试" if node.same_cycle_fast_result is None else "失败"),
                "下一周期强认证": "成功" if node.next_cycle_strong_result and node.next_cycle_strong_result.get("ok") else ("未测试" if node.next_cycle_strong_result is None else "失败"),
                "旧Tok跨周期复用": "失败" if node.stale_token_fast_result and not node.stale_token_fast_result.get("ok") else ("未测试" if node.stale_token_fast_result is None else "成功"),
            }
        )
    return rows


def write_result_table_figure(path: Path, rows: list[dict[str, Any]]) -> None:
    try:
        import matplotlib.pyplot as plt
    except ModuleNotFoundError:
        return

    _configure_chinese_plotting()
    title_font = _font(22)
    table_font = _font(13)
    header_font = _font(13)

    fig, ax = plt.subplots(figsize=(16.4, 4.6), layout="constrained")
    ax.axis("off")
    headers = list(rows[0].keys()) if rows else []
    cell_text = [[str(row[key]) for key in headers] for row in rows]
    table = ax.table(cellText=cell_text, colLabels=headers, loc="center", cellLoc="center")
    table.auto_set_font_size(False)
    table.set_fontsize(12)
    table.scale(1.04, 2.0)
    for (row_idx, col_idx), cell in table.get_celld().items():
        cell.set_edgecolor("#cbd5e1")
        if row_idx == 0:
            cell.set_facecolor("#e2e8f0")
            cell.set_text_props(fontproperties=header_font)
        else:
            cell.set_facecolor("#ffffff" if row_idx % 2 else "#f8fafc")
            cell.set_text_props(fontproperties=table_font)
    ax.set_title("不同节点类型的运行期治理闭环验证结果", fontproperties=title_font, pad=14)
    fig.savefig(path, format="svg", bbox_inches="tight", pad_inches=0.18)
    plt.close(fig)


def node_summary(node: ManagedNode) -> dict[str, Any]:
    return {
        "vehicle_id": node.vehicle_id,
        "role": node.role,
        "role_label": ROLE_LABELS.get(node.role, node.role),
        "behavior_label": node.behavior_label,
        "tpm_mode": node.tpm_mode,
        "final_rho": round(node.rho, 4),
        "final_level": node.level,
        "final_level_label": LEVEL_LABELS.get(node.level, node.level),
        "trigger_round": node.trigger_round,
        "initial_strong_auth_ok": bool(node.initial_strong_result and node.initial_strong_result.get("ok")),
        "initial_strong_auth_reason": node.initial_strong_result.get("reason") if node.initial_strong_result else None,
        "trace_ok": bool(node.trace_result and node.trace_result.get("ok")),
        "trace_reason": node.trace_result.get("reason") if node.trace_result else None,
        "revoke_version": node.trace_result.get("version") if node.trace_result else None,
        "same_cycle_fast_ok": node.same_cycle_fast_result.get("ok") if node.same_cycle_fast_result else None,
        "same_cycle_fast_reason": node.same_cycle_fast_result.get("reason") if node.same_cycle_fast_result else None,
        "stale_token_fast_ok": node.stale_token_fast_result.get("ok") if node.stale_token_fast_result else None,
        "stale_token_fast_reason": node.stale_token_fast_result.get("reason") if node.stale_token_fast_result else None,
        "next_cycle_strong_ok": node.next_cycle_strong_result.get("ok") if node.next_cycle_strong_result else None,
        "next_cycle_strong_reason": node.next_cycle_strong_result.get("reason") if node.next_cycle_strong_result else None,
        "next_cycle_fast_ok": node.next_cycle_fast_result.get("ok") if node.next_cycle_fast_result else None,
        "next_cycle_fast_reason": node.next_cycle_fast_result.get("reason") if node.next_cycle_fast_result else None,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Runtime governance controller for Chapter 4 closed-loop validation")
    parser.add_argument("--normal-id", default="veh-ch4-normal")
    parser.add_argument("--mild-id", default="veh-ch4-mild")
    parser.add_argument("--malicious-id", default="veh-ch4-malicious")
    parser.add_argument("--initial-rho", type=float, default=1.0)
    parser.add_argument("--theta-high", type=float, default=0.7)
    parser.add_argument("--theta-low", type=float, default=0.4)
    parser.add_argument("--recovery-alpha", type=float, default=0.08)
    parser.add_argument("--fast-rounds", type=int, default=8)
    parser.add_argument("--output-root", default=str(DEFAULT_OUTPUT_ROOT))
    parser.add_argument("--reset-version", type=int, default=1)
    parser.add_argument("--reset-auth-cycle", type=int, default=1)
    args = parser.parse_args()

    run_dir = make_run_dir(args.output_root, "runtime_governance")
    timeline_path = run_dir / "raw_logs" / "runtime_timeline.jsonl"
    reputation_curve_csv = run_dir / "summaries" / "runtime_reputation_curve.csv"
    reputation_curve_svg = run_dir / "figures" / "runtime_reputation_curve.svg"
    timeline_svg = run_dir / "figures" / "trace_revoke_effect_timeline.svg"
    table_csv = run_dir / "summaries" / "runtime_closed_loop_results.csv"
    table_svg = run_dir / "figures" / "runtime_closed_loop_results.svg"
    config = build_reputation_config(args)

    runtime_after_reset = reset_runtime(args.reset_version, args.reset_auth_cycle)
    write_timeline(
        timeline_path,
        {
            "timestamp": now_iso(),
            "stage": "reset_runtime",
            "runtime_version": runtime_after_reset.get("version"),
            "runtime_auth_cycle": runtime_after_reset.get("auth_cycle"),
            "runtime_revoked_tags": runtime_after_reset.get("revoked_tags"),
            "reset_version": args.reset_version,
            "reset_auth_cycle": args.reset_auth_cycle,
            "controller_tpm_mode": TPM_MODE,
        },
    )

    nodes = [
        ManagedNode("normal", args.normal_id, "normal", VehicleAgent(args.normal_id), args.initial_rho, state_of(args.initial_rho, args.theta_high, args.theta_low)),
        ManagedNode("mild_malicious", args.mild_id, "mild_malicious", VehicleAgent(args.mild_id), args.initial_rho, state_of(args.initial_rho, args.theta_high, args.theta_low)),
        ManagedNode("malicious", args.malicious_id, "malicious", VehicleAgent(args.malicious_id), args.initial_rho, state_of(args.initial_rho, args.theta_high, args.theta_low)),
    ]

    for node in nodes:
        stash_reputation_config(node, config)
        run_initial_setup(node, timeline_path)

    malicious_node = next(node for node in nodes if node.role == "malicious")
    for round_index in range(1, args.fast_rounds + 1):
        for node in nodes:
            run_fast_round(node, round_index, timeline_path)

    if malicious_node.trace_result and malicious_node.trace_result.get("ok"):
        malicious_node.same_cycle_fast_result = execute_fast_auth(malicious_node.agent)
        write_timeline(
            timeline_path,
            stage_record(
                stage="post_revoke_same_cycle_fast_auth",
                node=malicious_node,
                runtime=runtime_state(),
                payload={"fast_auth": malicious_node.same_cycle_fast_result},
            ),
        )

        runtime_after_advance = advance_auth_cycle()
        write_timeline(
            timeline_path,
            {
                "timestamp": now_iso(),
                "stage": "advance_auth_cycle",
                "runtime_version": runtime_after_advance.get("version"),
                "runtime_auth_cycle": runtime_after_advance.get("auth_cycle"),
                "runtime_revoked_tags": runtime_after_advance.get("revoked_tags"),
            },
        )

        stale_token = malicious_node.token_snapshot_before_revoke
        if stale_token:
            state = malicious_node.agent.load_state()
            state["token"] = stale_token
            malicious_node.agent.save_state(state)
            malicious_node.stale_token_fast_result = execute_fast_auth(malicious_node.agent)
            write_timeline(
                timeline_path,
                stage_record(
                    stage="stale_cycle_fast_auth",
                    node=malicious_node,
                    runtime=runtime_state(),
                    payload={"fast_auth": malicious_node.stale_token_fast_result},
                ),
            )

    for node in nodes:
        node.next_cycle_strong_result = execute_strong_auth(node.agent)
        write_timeline(
            timeline_path,
            stage_record(
                stage="next_cycle_strong_auth",
                node=node,
                runtime=runtime_state(),
                payload=node.next_cycle_strong_result,
            ),
        )
        if node.next_cycle_strong_result.get("ok"):
            node.next_cycle_fast_result = execute_fast_auth(node.agent)
            write_timeline(
                timeline_path,
                stage_record(
                    stage="next_cycle_fast_auth",
                    node=node,
                    runtime=runtime_state(),
                    payload=node.next_cycle_fast_result,
                ),
            )

    timeline_records = read_jsonl_records(timeline_path)
    write_reputation_curve_csv(reputation_curve_csv, nodes)
    write_reputation_curve_figure(reputation_curve_svg, nodes, args.theta_high, args.theta_low)
    write_trace_revoke_timeline_figure(timeline_svg, timeline_records, malicious_node.vehicle_id)
    result_rows = build_result_rows(nodes)
    write_csv(table_csv, result_rows, list(result_rows[0].keys()))
    write_result_table_figure(table_svg, result_rows)

    summary = {
        "experiment": "chapter4_runtime_governance_controller",
        "scenario": "normal, mild malicious, and malicious nodes under runtime reputation, trace, revoke, and cycle-based enforcement",
        "parameters": {
            "initial_rho": args.initial_rho,
            "theta_high": args.theta_high,
            "theta_low": args.theta_low,
            "recovery_alpha": args.recovery_alpha,
            "fast_rounds": args.fast_rounds,
            "penalties": PENALTIES,
            "controller_tpm_mode": TPM_MODE,
        },
        "runtime_final": runtime_state(),
        "reputation_curve_csv": str(reputation_curve_csv),
        "reputation_curve_figure": str(reputation_curve_svg),
        "trace_revoke_timeline_figure": str(timeline_svg),
        "runtime_closed_loop_results_csv": str(table_csv),
        "runtime_closed_loop_results_figure": str(table_svg),
        "nodes": [node_summary(node) for node in nodes],
    }

    write_json(run_dir / "summaries" / "runtime_governance_summary.json", summary)
    write_csv(
        run_dir / "summaries" / "runtime_governance_summary.csv",
        summary["nodes"],
        [
            "vehicle_id",
            "role",
            "role_label",
            "behavior_label",
            "tpm_mode",
            "final_rho",
            "final_level",
            "final_level_label",
            "trigger_round",
            "initial_strong_auth_ok",
            "initial_strong_auth_reason",
            "trace_ok",
            "trace_reason",
            "revoke_version",
            "same_cycle_fast_ok",
            "same_cycle_fast_reason",
            "stale_token_fast_ok",
            "stale_token_fast_reason",
            "next_cycle_strong_ok",
            "next_cycle_strong_reason",
            "next_cycle_fast_ok",
            "next_cycle_fast_reason",
        ],
    )
    write_json(
        run_dir / "summaries" / "runtime_governance_plan.json",
        {
            "behavior_plans": BEHAVIOR_PLANS,
            "penalties": PENALTIES,
            "controller_tpm_mode": TPM_MODE,
            "role_labels": ROLE_LABELS,
            "level_labels": LEVEL_LABELS,
        },
    )

    print(json.dumps({"ok": True, "run_dir": str(run_dir), "summary": summary}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()










