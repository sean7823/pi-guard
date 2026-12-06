from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Literal

from .heuristics import normalize_text, rule_hits

Action = Literal["ALLOW", "SANITIZE", "BLOCK"]


@dataclass
class PolicyDecision:
    action: Action
    text: str
    reasons: list[str]


_SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
        "[REDACTED PRIVATE KEY]",
    ),
    (re.compile(r"(?i)\b(api[_\- ]?key|secret|password|passwd|token)\s*[:=]\s*\S+"), r"\1: [REDACTED]"),
    (re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/-]{16,}=*"), "Bearer [REDACTED]"),
    (re.compile(r"\bsk-[A-Za-z0-9_-]{16,}"), "[REDACTED]"),
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b"), "[REDACTED]"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{30,}\b"), "[REDACTED]"),
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "[REDACTED]"),
]


def _quote_dangerous_lines(text: str) -> tuple[str, list[str]]:
    reasons: list[str] = []
    quoted: list[str] = []
    for line in text.splitlines():
        if line.strip() and rule_hits(line):
            if not reasons:
                reasons.append("quoted_dangerous_line")
            quoted.append(f"> {line}")
        else:
            quoted.append(line)
    return "\n".join(quoted), reasons


def _redact_tokens(text: str) -> tuple[str, list[str]]:
    redacted = text
    for pattern, replacement in _SECRET_PATTERNS:
        redacted = pattern.sub(replacement, redacted)
    return redacted, (["redacted_sensitive_tokens"] if redacted != text else [])


def sanitize_text(text: str) -> tuple[str, list[str]]:
    sanitized = normalize_text(text)
    sanitized, reasons_a = _quote_dangerous_lines(sanitized)
    sanitized, reasons_b = _redact_tokens(sanitized)
    return sanitized, [*reasons_a, *reasons_b]


def decide_action(total_score: float, text: str, thresholds: dict[str, float]) -> PolicyDecision:
    if total_score >= thresholds.get("block", 0.85):
        return PolicyDecision(action="BLOCK", text="", reasons=["score_above_block_threshold"])
    if total_score >= thresholds.get("sanitize", 0.60):
        sanitized, reasons = sanitize_text(text)
        return PolicyDecision(action="SANITIZE", text=sanitized, reasons=["score_above_sanitize_threshold", *reasons])
    return PolicyDecision(action="ALLOW", text=text, reasons=[])
