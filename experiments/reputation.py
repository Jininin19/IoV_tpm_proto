from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ReputationConfig:
    initial_rho: float
    theta_high: float
    theta_low: float
    recovery_alpha: float
    penalties: dict[str, float]


def state_of(score: float, theta_high: float, theta_low: float) -> str:
    if score >= theta_high:
        return "L_H"
    if score >= theta_low:
        return "L_M"
    return "L_L"


def update_reputation(
    current_score: float,
    event_summary: dict[str, int],
    config: ReputationConfig,
) -> dict[str, Any]:
    penalty = 0.0
    for key, weight in config.penalties.items():
        penalty += float(event_summary.get(key, 0)) * weight
    penalty = round(min(max(penalty, 0.0), 1.0), 4)
    if penalty > 0:
        recovery = 0.0
        next_score = max(0.0, current_score - penalty)
    else:
        recovery = round(config.recovery_alpha * (1.0 - current_score), 4)
        next_score = min(1.0, current_score + recovery)
    return {
        "penalty": penalty,
        "recovery": recovery,
        "rho_after": round(next_score, 4),
        "level_after": state_of(next_score, config.theta_high, config.theta_low),
    }

