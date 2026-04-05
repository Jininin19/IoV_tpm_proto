---
name: perf-eval-pipeline
description: Run, refine, or interpret the performance evaluation workflow for the IoV TPM thesis prototype. Use when Codex needs to execute or improve throughput, latency, mixed-load, and malicious-traffic performance experiments under experiments/perf_eval, and export thesis-ready summaries and figures.
---

# Performance Eval Pipeline

Use the existing performance pipeline:
- `experiments/perf_eval/bench_runner.py`
- `experiments/perf_eval/summarize_perf.py`
- `experiments/perf_eval/plot_perf_results.py`
- `experiments/perf_eval/configs/perf_eval.yaml`

## Default Workflow

1. Confirm issuer, RSU, and TA services are reachable.
2. Run:
   - `python -m experiments.perf_eval.bench_runner --config experiments/perf_eval/configs/perf_eval.yaml`
3. Take the returned run directory and execute:
   - `python -m experiments.perf_eval.summarize_perf --input <run_dir>`
   - `python -m experiments.perf_eval.plot_perf_results --input <run_dir>`
4. Inspect:
   - `raw_logs/request_log.jsonl`
   - `summaries/perf_summary.json`
   - `summaries/perf_summary.csv`
   - `summaries/resource_summary.csv`
   - `figures/*.svg`

## Metric Rules

- Separate legal traffic and malicious traffic semantics.
- Prefer explicit names such as legal request success ratio, legal average latency, malicious replay rejection ratio, and degradation under malicious mix.
- If current scripts expose only `count`, `total_count`, or `reject_count`, consider patching summaries or labels so the final interpretation is thesis-friendly.
- Keep strong auth, fast auth, mixed load, and malicious mix distinguishable in summaries and plots.

## Typical Improvement Targets

- Replace ambiguous axis labels with thesis terminology.
- Ensure mixed-load and malicious-mix summaries explain what traffic is legal and what traffic is adversarial.
- Preserve both JSON and CSV outputs.
- Keep SVG output stable for paper use.

## Files To Patch When Needed

- `experiments/perf_eval/summarize_perf.py`
- `experiments/perf_eval/plot_perf_results.py`
- `experiments/common.py`

Do not treat a raw debug plot as a final paper figure without checking labels and metric meaning.
