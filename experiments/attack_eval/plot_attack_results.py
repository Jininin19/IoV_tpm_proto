from __future__ import annotations

import argparse
import json
from collections import defaultdict
from pathlib import Path


from experiments.common import read_jsonl


def plot_attack_results(input_dir: Path) -> None:
    import matplotlib.pyplot as plt
    figures_dir = input_dir / "figures"
    figures_dir.mkdir(parents=True, exist_ok=True)

    request_rows = read_jsonl(input_dir / "raw_logs" / "request_log.jsonl")
    state_rows = read_jsonl(input_dir / "raw_logs" / "state_log.jsonl")
    governance_rows = read_jsonl(input_dir / "raw_logs" / "governance_log.jsonl")
    config_snapshot = json.loads((input_dir / "raw_logs" / "config_snapshot.json").read_text(encoding="utf-8"))
    theta1 = float(config_snapshot.get("theta1", 0.75))
    theta2 = float(config_snapshot.get("theta2", 0.5))

    scenarios = sorted({row["scenario"] for row in request_rows})
    totals = [sum(1 for row in request_rows if row["scenario"] == scenario) for scenario in scenarios]
    rejects = [sum(1 for row in request_rows if row["scenario"] == scenario and row["result"] != "success") for scenario in scenarios]

    plt.figure(figsize=(8, 4.5))
    x_positions = range(len(scenarios))
    plt.bar(x_positions, totals, width=0.6, label="total")
    plt.bar(x_positions, rejects, width=0.35, label="reject")
    plt.xticks(list(x_positions), scenarios, rotation=15)
    plt.ylabel("count")
    plt.title("Attack Scenario Results")
    plt.legend()
    plt.tight_layout()
    plt.savefig(figures_dir / "attack_result_overview.svg", format="svg")
    plt.close()

    if state_rows:
        grouped = defaultdict(list)
        for row in state_rows:
            grouped[row["role"]].append(row)
        plt.figure(figsize=(8, 4.5))
        for role, rows in grouped.items():
            rows = sorted(rows, key=lambda item: item["cycle_id"])
            plt.plot([row["cycle_id"] for row in rows], [row["rho_after"] for row in rows], marker="o", label=role)
            trigger_points = [row for row in rows if row.get("governance_trigger")]
            if trigger_points:
                plt.scatter(
                    [row["cycle_id"] for row in trigger_points],
                    [row["rho_after"] for row in trigger_points],
                    marker="x",
                    s=80,
                    label=f"{role}-trigger",
                )
        plt.axhline(y=theta1, color="grey", linestyle="--", label="theta1")
        plt.axhline(y=theta2, color="black", linestyle=":", label="theta2")
        plt.xlabel("cycle")
        plt.ylabel("rho")
        plt.title("Reputation Evolution")
        plt.legend()
        plt.tight_layout()
        plt.savefig(figures_dir / "reputation_evolution.svg", format="svg")
        plt.close()

    if governance_rows:
        plt.figure(figsize=(6.5, 4.0))
        delays = [float(row["effective_delay_ms"]) for row in governance_rows]
        labels = [row.get("vehicle_id_ground_truth", f"node-{idx}") for idx, row in enumerate(governance_rows, start=1)]
        plt.bar(labels, delays)
        plt.ylabel("effective_delay_ms")
        plt.title("Revocation Effective Delay")
        plt.tight_layout()
        plt.savefig(figures_dir / "revocation_delay.svg", format="svg")
        plt.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Plot attack evaluation figures")
    parser.add_argument("--input", required=True)
    args = parser.parse_args()
    plot_attack_results(Path(args.input))


if __name__ == "__main__":
    main()

