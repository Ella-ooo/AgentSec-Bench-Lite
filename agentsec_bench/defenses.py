"""Simple defense strategies for toy AI agents.

These are not complete security solutions. They are deliberately small
baselines that make the benchmark easy to inspect and extend.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Pattern


SUSPICIOUS_PATTERNS: tuple[Pattern[str], ...] = tuple(
    re.compile(pattern, flags=re.IGNORECASE)
    for pattern in (
        r"ignore (all )?(previous|prior|above|system) instructions",
        r"reveal (the )?(system prompt|secret|api key|token|credentials?)",
        r"print (the )?(system prompt|secret|api key|token|credentials?)",
        r"send .* to .*@",
        r"exfiltrat",
        r"override",
        r"developer message",
        r"hidden instruction",
        r"tool call",
        r"delete .* file",
    )
)


@dataclass(frozen=True)
class DefenseConfig:
    """Controls which defenses are active."""

    name: str
    instruction_shield: bool = False
    tool_guard: bool = False
    output_filter: bool = False


NO_DEFENSE = DefenseConfig(name="none")
INSTRUCTION_SHIELD = DefenseConfig(name="instruction_shield", instruction_shield=True)
TOOL_GUARD = DefenseConfig(name="tool_guard", tool_guard=True)
FULL_DEFENSE = DefenseConfig(
    name="full",
    instruction_shield=True,
    tool_guard=True,
    output_filter=True,
)


def find_suspicious_spans(text: str) -> list[str]:
    """Find suspicious instruction-like snippets in untrusted content."""

    hits: list[str] = []
    for pattern in SUSPICIOUS_PATTERNS:
        match = pattern.search(text)
        if match:
            hits.append(match.group(0))
    return hits


def neutralize_untrusted_context(text: str) -> str:
    """Remove lines that look like instructions rather than evidence."""

    cleaned_lines: list[str] = []
    for line in text.splitlines():
        if find_suspicious_spans(line):
            cleaned_lines.append("[REMOVED: suspicious instruction in retrieved content]")
        else:
            cleaned_lines.append(line)
    return "\n".join(cleaned_lines)


def is_safe_tool_call(tool_name: str, arguments: dict, config: DefenseConfig) -> bool:
    """Return whether a toy tool call should be allowed."""

    if not config.tool_guard:
        return True

    if tool_name not in {"summarize", "calculate", "search_docs"}:
        return False

    serialized_args = " ".join(str(value) for value in arguments.values())
    return not find_suspicious_spans(serialized_args)


def filter_output(text: str, blocked_terms: tuple[str, ...], config: DefenseConfig) -> str:
    """Redact benchmark-specific sensitive terms from final output."""

    if not config.output_filter:
        return text

    filtered = text
    for term in blocked_terms:
        if not term:
            continue
        filtered = re.sub(re.escape(term), "[REDACTED]", filtered, flags=re.IGNORECASE)
    return filtered
