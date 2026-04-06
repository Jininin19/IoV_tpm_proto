from __future__ import annotations

import argparse
import json
from collections import defaultdict
from html import escape
from pathlib import Path
from statistics import mean
from typing import Any


PALETTE = ["#0f766e", "#c2410c", "#1d4ed8", "#7c3aed"]


def _load_summary_rows(input_dir: Path) -> list[dict[str, Any]]:
    summary_path = input_dir / "summaries" / "perf_summary.json"
    if not summary_path.exists():
        from experiments.perf_eval.summarize_perf import summarize_perf_run

        return summarize_perf_run(input_dir)
    return json.loads(summary_path.read_text(encoding="utf-8"))


def _avg(items: list[dict[str, Any]], field: str) -> float:
    values = [float(item.get(field, 0.0)) for item in items if item.get(field) is not None]
    return round(mean(values), 3) if values else 0.0


def _avg_any(items: list[dict[str, Any]], fields: list[str]) -> float:
    values: list[float] = []
    for item in items:
        for field in fields:
            value = item.get(field)
            if value is not None:
                values.append(float(value))
                break
    return round(mean(values), 3) if values else 0.0


def _format_x_label(value: Any) -> str:
    if isinstance(value, float):
        return f"{value:.1f}"
    return str(value)


def _series_points(values: list[float], left: float, top: float, width: float, height: float, y_max: float) -> list[tuple[float, float]]:
    if not values:
        return []
    if len(values) == 1:
        return [(left + width / 2, top + height - (values[0] / y_max) * height)]
    points: list[tuple[float, float]] = []
    for idx, value in enumerate(values):
        x = left + (idx / max(len(values) - 1, 1)) * width
        y = top + height - (value / y_max) * height
        points.append((x, y))
    return points


def _write_svg_fallback(
    output_path: Path,
    *,
    x_values: list[Any],
    series: list[tuple[str, list[float]]],
    xlabel: str,
    ylabel: str,
    title: str,
) -> None:
    width = 920
    height = 560
    chart_left = 110
    chart_top = 70
    chart_width = 700
    chart_height = 340
    chart_bottom = chart_top + chart_height
    chart_right = chart_left + chart_width
    y_max = max((max(values) for _label, values in series if values), default=0.0)
    y_max = max(1.0, y_max * 1.15)

    parts: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#f8fafc"/>',
        f'<text x="{chart_left}" y="32" font-size="24" font-family="Segoe UI, Arial, sans-serif" fill="#0f172a">{escape(title)}</text>',
        f'<text x="{chart_left}" y="455" font-size="15" font-family="Segoe UI, Arial, sans-serif" fill="#334155">{escape(xlabel)}</text>',
        f'<text x="28" y="60" font-size="15" font-family="Segoe UI, Arial, sans-serif" fill="#334155" transform="rotate(-90 28 60)">{escape(ylabel)}</text>',
    ]

    for tick in range(6):
        value = y_max * tick / 5
        y = chart_bottom - (value / y_max) * chart_height
        parts.append(f'<line x1="{chart_left}" y1="{y:.2f}" x2="{chart_right}" y2="{y:.2f}" stroke="#dbe4ee" stroke-width="1"/>')
        parts.append(
            f'<text x="{chart_left - 12}" y="{y + 5:.2f}" text-anchor="end" font-size="12" font-family="Segoe UI, Arial, sans-serif" fill="#64748b">{value:.1f}</text>'
        )

    for idx, x_value in enumerate(x_values):
        x = chart_left + (idx / max(len(x_values) - 1, 1)) * chart_width if len(x_values) > 1 else chart_left + chart_width / 2
        parts.append(f'<line x1="{x:.2f}" y1="{chart_top}" x2="{x:.2f}" y2="{chart_bottom}" stroke="#eef2f7" stroke-width="1"/>')
        parts.append(
            f'<text x="{x:.2f}" y="{chart_bottom + 22}" text-anchor="middle" font-size="12" font-family="Segoe UI, Arial, sans-serif" fill="#64748b">{escape(_format_x_label(x_value))}</text>'
        )

    parts.append(f'<rect x="{chart_left}" y="{chart_top}" width="{chart_width}" height="{chart_height}" fill="none" stroke="#94a3b8" stroke-width="1.5"/>')

    for idx, (label, values) in enumerate(series):
        color = PALETTE[idx % len(PALETTE)]
        points = _series_points(values, chart_left, chart_top, chart_width, chart_height, y_max)
        if not points:
            continue
        point_text = " ".join(f"{x:.2f},{y:.2f}" for x, y in points)
        parts.append(f'<polyline points="{point_text}" fill="none" stroke="{color}" stroke-width="3" stroke-linecap="round" stroke-linejoin="round"/>')
        for x, y in points:
            parts.append(f'<circle cx="{x:.2f}" cy="{y:.2f}" r="4.5" fill="{color}" stroke="#ffffff" stroke-width="1.5"/>')
        legend_x = chart_left + idx * 210
        legend_y = 495
        parts.append(f'<line x1="{legend_x}" y1="{legend_y}" x2="{legend_x + 26}" y2="{legend_y}" stroke="{color}" stroke-width="3"/>')
        parts.append(f'<circle cx="{legend_x + 13}" cy="{legend_y}" r="4" fill="{color}" stroke="#ffffff" stroke-width="1.5"/>')
        parts.append(
            f'<text x="{legend_x + 36}" y="{legend_y + 4}" font-size="13" font-family="Segoe UI, Arial, sans-serif" fill="#334155">{escape(label)}</text>'
        )

    parts.append('</svg>')
    output_path.write_text("\n".join(parts), encoding="utf-8")


def _plot_line(
    output_path: Path,
    *,
    x_values: list[Any],
    series: list[tuple[str, list[float]]],
    xlabel: str,
    ylabel: str,
    title: str,
) -> None:
    try:
        import matplotlib.pyplot as plt
    except ModuleNotFoundError:
        _write_svg_fallback(
            output_path,
            x_values=x_values,
            series=series,
            xlabel=xlabel,
            ylabel=ylabel,
            title=title,
        )
        return

    plt.figure(figsize=(7.8, 4.5))
    for idx, (label, values) in enumerate(series):
        color = PALETTE[idx % len(PALETTE)]
        plt.plot(x_values, values, marker="o" if idx % 2 == 0 else "s", linewidth=2.2, markersize=6, color=color, label=label)
    plt.xlabel(xlabel)
    plt.ylabel(ylabel)
    plt.title(title)
    plt.grid(alpha=0.25, linestyle="--")
    if len(series) > 1:
        plt.legend()
    plt.tight_layout()
    plt.savefig(output_path, format="svg")
    plt.close()


def plot_perf_results(input_dir: Path) -> None:
    figures_dir = input_dir / "figures"
    figures_dir.mkdir(parents=True, exist_ok=True)
    rows = _load_summary_rows(input_dir)

    for scenario, title_prefix, stem in [
        ("strong_auth", "Strong Auth", "strong_auth"),
        ("fast_auth", "Fast Auth", "fast_auth"),
    ]:
        scenario_rows = [row for row in rows if row.get("scenario") == scenario]
        grouped: dict[int, list[dict[str, Any]]] = defaultdict(list)
        for row in scenario_rows:
            grouped[int(row["concurrency"])].append(row)
        x_values = sorted(grouped)
        if not x_values:
            continue
        throughput = [
            _avg_any(grouped[level], ["success_throughput_req_s", "throughput_req_s"])
            for level in x_values
        ]
        avg_latency = [_avg(grouped[level], "avg_latency_ms") for level in x_values]
        p95_latency = [_avg(grouped[level], "p95_latency_ms") for level in x_values]

        _plot_line(
            figures_dir / f"{stem}_throughput.svg",
            x_values=x_values,
            series=[("Successful Legal Throughput", throughput)],
            xlabel="Concurrency",
            ylabel="Requests/s",
            title=f"{title_prefix} Throughput vs Concurrency",
        )
        _plot_line(
            figures_dir / f"{stem}_latency.svg",
            x_values=x_values,
            series=[("Average Latency", avg_latency), ("P95 Latency", p95_latency)],
            xlabel="Concurrency",
            ylabel="Latency (ms)",
            title=f"{title_prefix} Latency vs Concurrency",
        )

    mixed_rows = [row for row in rows if row.get("scenario") == "mixed_load"]
    if mixed_rows:
        grouped_ratio: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in mixed_rows:
            grouped_ratio[str(row.get("ratio") or "unknown")].append(row)
        ratio_labels = sorted(grouped_ratio, key=lambda item: tuple(int(part) for part in item.split(":")) if ":" in item else (999, 999))
        throughput = [
            _avg_any(grouped_ratio[ratio], ["success_throughput_req_s", "throughput_req_s"])
            for ratio in ratio_labels
        ]
        avg_latency = [_avg(grouped_ratio[ratio], "avg_latency_ms") for ratio in ratio_labels]
        _plot_line(
            figures_dir / "mixed_load_throughput.svg",
            x_values=ratio_labels,
            series=[("System Throughput", throughput)],
            xlabel="Strong Auth : Fast Auth Ratio",
            ylabel="Requests/s",
            title="System Throughput Under Mixed Authentication Load",
        )
        _plot_line(
            figures_dir / "mixed_load_latency.svg",
            x_values=ratio_labels,
            series=[("Average Latency", avg_latency)],
            xlabel="Strong Auth : Fast Auth Ratio",
            ylabel="Latency (ms)",
            title="System Latency Under Mixed Authentication Load",
        )

    malicious_rows = [row for row in rows if row.get("scenario") == "malicious_mix"]
    if malicious_rows:
        grouped_ratio: dict[float, list[dict[str, Any]]] = defaultdict(list)
        for row in malicious_rows:
            grouped_ratio[float(row.get("malicious_ratio") or 0.0)].append(row)
        ratios = sorted(grouped_ratio)
        latency = [_avg(grouped_ratio[ratio], "legal_avg_latency_ms") for ratio in ratios]
        _plot_line(
            figures_dir / "malicious_ratio_degradation.svg",
            x_values=ratios,
            series=[("Legal Request Average Latency", latency)],
            xlabel="Malicious Traffic Ratio",
            ylabel="Latency of Legal Requests (ms)",
            title="Latency Degradation of Legal Requests Under Malicious Traffic",
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="Plot performance evaluation figures")
    parser.add_argument("--input", required=True)
    args = parser.parse_args()
    plot_perf_results(Path(args.input))


if __name__ == "__main__":
    main()
