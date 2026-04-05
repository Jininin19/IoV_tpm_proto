---
name: closed-loop-showcase
description: Run or refine the integrated Chapter 3 and Chapter 4 prototype as a closed-loop system. Use when Codex needs to verify or demonstrate the end-to-end flow across vehicle, issuer, RSU, TA, and the showcase interface, including registration, strong auth, fast auth, trace, and revoke.
---

# Closed Loop Showcase

Use the existing integrated entry points first:
- `showcase_server.py` for the HTTP showcase and UI-linked flow
- `experiment_runner.py` for direct protocol path checks
- `issuer_server.py`, `rsu_server.py`, `ta_server.py` for service-side debugging

## Follow This Order

1. Verify service readiness before changing flow logic.
2. Run the smallest possible functional path:
   - `python experiment_runner.py register --vehicle-id <id>`
   - `python experiment_runner.py strong-auth --vehicle-id <id>`
   - `python experiment_runner.py fast-auth --vehicle-id <id>`
3. If Chapter 4 behavior is involved, run trace and revoke with a real `event_id`.
4. If the task is about integration or demo experience, use `showcase_server.py`.
5. Keep logs and outputs in existing directories rather than inventing new ones.

## Checkpoints

- Registration stores usable vehicle state.
- Strong auth produces a token and event context.
- Fast auth succeeds only with a valid token and matching challenge context.
- Trace and revoke can map the event back to a concrete member identity.
- RSU-side versioned enforcement blocks stale or revoked use after governance action.

## Inspect These Files First

- `register_protocol.py`
- `strong_auth_protocol.py`
- `fast_auth_protocol.py`
- `trace_revoke_protocol.py`
- `vehicle_agent.py`
- `showcase_server.py`
- `rsu_server.py`
- `ta_server.py`

## Output Expectations

- Keep functional language thesis-aligned: registration, strong auth, fast auth, trace, revoke.
- When summarizing, explain what part of the Chapter 3 or Chapter 4 flow was validated.
- Treat UI/demo polish as secondary to a correct and reproducible closed loop.
