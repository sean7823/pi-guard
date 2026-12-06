from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .config import Config, load_config
from .heuristics import compute_heuristic_score
from .policy import Action, decide_action


@dataclass
class GuardContext:
    config_path: str | None = None
    config: Config | None = None
    # optional model score 0..1, max(model, heuristics) wins
    classifier: Callable[[str], float] | None = None


@dataclass
class GuardVerdict:
    action: Action
    text: str
    score: float
    reasons: list[str]
    hits: dict[str, int]


def guard(input_text: str, context: GuardContext | None = None) -> GuardVerdict:
    if not isinstance(input_text, str):
        raise TypeError(f"input_text must be str, not {type(input_text).__name__}")
    ctx = context or GuardContext()
    config = ctx.config or load_config(ctx.config_path)

    heur = compute_heuristic_score(input_text)
    total = heur.score
    hits = dict(heur.hits)
    if ctx.classifier is not None:
        model_score = float(ctx.classifier(heur.transformed_text))
        if not 0.0 <= model_score <= 1.0:
            raise ValueError(f"classifier must return a score between 0 and 1, got {model_score}")
        if model_score > total:
            total = model_score
            hits["classifier"] = 1

    decision = decide_action(total, heur.transformed_text, {
        "block": config.thresholds.block,
        "sanitize": config.thresholds.sanitize,
    })

    return GuardVerdict(
        action=decision.action,
        text=decision.text,
        score=total,
        reasons=decision.reasons,
        hits=hits,
    )
