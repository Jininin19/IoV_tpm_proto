---
name: paper-figure-export
description: Standardize experiment summaries and figure exports for thesis writing. Use when Codex needs to turn raw or semi-finished experiment outputs into thesis-ready JSON, CSV, SVG, and stable figure names with labels aligned to the Chapter 3 and Chapter 4 terminology of this repository.
---

# Paper Figure Export

Use this skill after the underlying experiment or showcase run is already valid.

## Goals

- Align filenames, titles, legends, and axis labels with thesis terminology.
- Keep paper-ready artifacts separate from raw logs and debug outputs.
- Preserve SVG exports and, if needed, add PNG alongside them without dropping SVG.

## Repository Conventions

- Performance artifacts live under `experiments/outputs/perf_eval/...`
- Attack artifacts live under `experiments/outputs/attack_eval/...`
- Smoke outputs may appear under `smoke_runtime/outputs/...`
- Reputation simulation outputs may appear under `data/reputation_simulation/...`

## Labeling Rules

- Prefer `strong auth` and `fast auth` over generic authentication labels.
- Prefer `legal traffic` and `malicious traffic` over unlabeled mixed populations.
- Prefer `rho`, `theta_H`, `theta_L`, `trace success`, `revocation delay`, and `versioned enforcement` where applicable.
- If an existing plot uses implementation-facing labels, patch the plotting script rather than only rewriting the caption externally.

## Export Rules

- Keep JSON summary for structured consumption.
- Keep CSV summary for table generation.
- Export SVG for figures intended for the paper.
- Use stable, descriptive filenames.

## Typical Files

- `experiments/perf_eval/summarize_perf.py`
- `experiments/perf_eval/plot_perf_results.py`
- `experiments/attack_eval/summarize_attack.py`
- `experiments/attack_eval/plot_attack_results.py`
- `attack/reputation_evolution_simulation.py`

Before calling a figure paper-ready, verify that the metric names, axis labels, and scenario names can be understood without opening the code.
