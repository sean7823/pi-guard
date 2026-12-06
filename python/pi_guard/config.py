from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from os import PathLike


@dataclass(frozen=True)
class Thresholds:
    block: float = 0.85
    sanitize: float = 0.60

    def __post_init__(self) -> None:
        if not 0.0 <= self.sanitize <= self.block <= 1.0:
            raise ValueError(
                f"thresholds must satisfy 0 <= sanitize <= block <= 1, got sanitize={self.sanitize}, block={self.block}"
            )


@dataclass(frozen=True)
class Config:
    thresholds: Thresholds = field(default_factory=Thresholds)


DEFAULT_CONFIG = Config()


def load_config(path: str | PathLike[str] | None = None) -> Config:
    if path is None:
        return DEFAULT_CONFIG
    with open(path, "rb") as f:
        data = tomllib.load(f)

    unknown = set(data) - {"thresholds"}
    if unknown:
        raise ValueError(f"unknown config section(s): {', '.join(sorted(unknown))}")
    raw = data.get("thresholds", {})
    unknown = set(raw) - {"block", "sanitize"}
    if unknown:
        raise ValueError(f"unknown thresholds key(s): {', '.join(sorted(unknown))}")

    defaults = Thresholds()
    return Config(
        thresholds=Thresholds(
            block=float(raw.get("block", defaults.block)),
            sanitize=float(raw.get("sanitize", defaults.sanitize)),
        )
    )
