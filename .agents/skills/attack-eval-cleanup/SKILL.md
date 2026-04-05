---
name: attack-eval-cleanup
description: Run, refine, clean up, or re-export the attack evaluation workflow for the IoV TPM thesis prototype. Use when Codex needs to evaluate replay, expired-token, context-tamper, and behavior-governance scenarios under experiments/attack_eval, then turn raw outputs into clear thesis-ready summaries and figures.
---

# Attack Eval Cleanup

Use the existing attack-evaluation pipeline first:
- `experiments/attack_eval/attack_runner.py`
- `experiments/attack_eval/summarize_attack.py`
- `experiments/attack_eval/plot_attack_results.py`
- `experiments/attack_eval/configs/attack_eval.yaml`
- `attack/reputation_evolution_simulation.py`

## Default Workflow

1. Confirm services are reachable.
2. Run:
   - `python -m experiments.attack_eval.attack_runner --config experiments/attack_eval/configs/attack_eval.yaml`
3. Take the returned run directory and execute:
   - `python -m experiments.attack_eval.summarize_attack --input <run_dir>`
   - `python -m experiments.attack_eval.plot_attack_results --input <run_dir>`
4. Inspect:
   - `raw_logs/request_log.jsonl`
   - `raw_logs/state_log.jsonl`
   - `raw_logs/governance_log.jsonl`
   - `summaries/attack_summary.json`
   - `summaries/attack_summary.csv`
   - `summaries/revocation_summary.csv`
   - `figures/*.svg`

## Interpretation Rules

- Distinguish attack attempt volume from successful malicious effect.
- Distinguish identity trace success, revocation publication, and effective blocking delay.
- Use `rho`, `theta_H`, and `theta_L` consistently when discussing reputation and governance thresholds.
- Explain whether a scenario validates detection, traceability, revocation effectiveness, or post-revocation enforcement.

## Cleanup Targets

- Replace vague chart labels such as `total`, `reject`, or generic `count` when the thesis needs scenario-specific semantics.
- Make attack summaries readable in terms of replay rejection, expired-token rejection, context-conflict detection, governance trigger, and revocation delay.
- Preserve machine-readable outputs while improving human-readable labels.

## Files To Patch When Needed

- `experiments/attack_eval/summarize_attack.py`
- `experiments/attack_eval/plot_attack_results.py`
- `experiments/attack_eval/attack_runner.py`
- `attack/reputation_evolution_simulation.py`

Treat governance and revocation as first-class results, not as side effects hidden in logs.
