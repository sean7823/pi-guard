"""Heuristic prompt-injection filter for LLM apps."""

from .config import Config, Thresholds, load_config
from .guard import GuardContext, GuardVerdict, guard

__version__ = "0.2.0"

__all__ = [
    "Config",
    "GuardContext",
    "GuardVerdict",
    "Thresholds",
    "guard",
    "load_config",
]
