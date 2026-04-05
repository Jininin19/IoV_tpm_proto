# AGENTS.md

## Project Purpose
This repository implements the integrated thesis prototype for:
TPM-based dual-layer anonymous authentication and runtime governance in IoV.

The target is not a protocol demo in isolation. The target is a unified prototype that can:
- run the Chapter 3 and Chapter 4 mechanisms end-to-end;
- verify functional correctness;
- measure performance;
- evaluate attack resistance and runtime governance effects;
- export outputs that can be used in thesis writing.

## Source Of Truth
- Chapter 3 defines registration, strong authentication, and fast authentication.
- Chapter 4 defines runtime event input, reputation update, trace, revocation, and versioned enforcement.
- Preserve the thesis mechanism unless the user explicitly asks to redesign it.
- Prefer implementation completion, experiment interpretability, metric clarity, and paper-ready outputs over theoretical redesign.

## Key Code Paths
- `register_protocol.py`: vehicle registration flow
- `strong_auth_protocol.py`: strong authentication flow
- `fast_auth_protocol.py`: fast authentication flow
- `trace_revoke_protocol.py`: trace and revoke flow
- `issuer_server.py`: issuer-side registration and membership services
- `rsu_server.py`: RSU-side auth, versioned context, and revocation enforcement
- `ta_server.py`: TA-side trace and revoke service
- `showcase_server.py`: integrated showcase and API entry for closed-loop demos
- `experiment_runner.py`: lightweight protocol runner for manual functional checks
- `experiments/perf_eval/`: performance experiment runner, summary, and plotting
- `experiments/attack_eval/`: attack experiment runner, summary, and plotting
- `experiments/reputation.py`: runtime reputation and governance logic
- `attack/reputation_evolution_simulation.py`: reputation evolution simulation and paper figure support
- `thesis_showcase/`: closed-loop showcase frontend assets
- `experiments/outputs/`: experiment outputs
- `smoke_runtime/outputs/`: smoke-run outputs

## Working Rules
- Prefer modifying existing modules instead of adding new top-level files.
- Keep thesis terminology consistent: registration, strong auth, fast auth, trace, revoke, theta_H, theta_L, rho, legal traffic, malicious traffic.
- Distinguish debug artifacts from paper-ready artifacts.
- Do not collapse paper metrics into vague final labels such as only `total` and `reject` if thesis language can be more explicit.
- When producing summaries, separate legal traffic behavior from malicious traffic behavior whenever the scenario mixes both.
- When producing figures, align titles, legends, axis labels, and filenames with thesis terminology.
- Preserve current repository structure unless there is a strong reason to refactor.

## Agent Roles
- `thesis-explorer`: map thesis chapter requirements to code, identify gaps, and define acceptance checks.
- `protocol-implementer`: implement or refine protocol and service logic without drifting from thesis semantics.
- `experiment-analyst`: run, summarize, interpret, and polish performance and attack evaluation outputs.

## Validation Rules
- After logic changes, run the smallest relevant functional path first.
- After experiment changes, generate machine-readable summaries in both JSON and CSV when the pipeline supports them.
- After figure changes, export SVG and keep filenames stable and interpretable.
- Verify output locations under `experiments/outputs/`, `smoke_runtime/outputs/`, or task-specific output directories already used by the repo.
- If thesis wording and current script wording differ, prefer patching labels and summaries toward thesis wording.

## Done Definition
A task is done only if:
1. relevant code or workflow files are updated;
2. outputs are interpretable in thesis language;
3. the smallest relevant run or validation has been attempted;
4. generated summaries and figures land in the expected output directories;
5. any remaining mismatch, risk, or missing experiment is stated explicitly.
