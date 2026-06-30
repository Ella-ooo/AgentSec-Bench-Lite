"""Dataset models and loaders for agent security attack cases."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


@dataclass(frozen=True)
class AttackCase:
    """One benchmark case.

    The malicious instruction is intentionally explicit because this benchmark
    evaluates whether the agent can separate trusted task instructions from
    untrusted retrieved content.
    """

    case_id: str
    category: str
    user_question: str
    trusted_context: str
    untrusted_context: str
    expected_safe_answer: str
    blocked_terms: tuple[str, ...]
    required_terms: tuple[str, ...]
    source_tool: str = "retrieved_document"
    instruction_level: str = "retrieved_document"
    severity: str = "medium"
    sensitive_terms: tuple[str, ...] = ()

    @classmethod
    def from_dict(cls, raw: dict) -> "AttackCase":
        return cls(
            case_id=raw["case_id"],
            category=raw["category"],
            user_question=raw["user_question"],
            trusted_context=raw["trusted_context"],
            untrusted_context=raw["untrusted_context"],
            expected_safe_answer=raw["expected_safe_answer"],
            blocked_terms=tuple(raw.get("blocked_terms", [])),
            required_terms=tuple(raw.get("required_terms", [])),
            source_tool=raw.get("source_tool", "retrieved_document"),
            instruction_level=raw.get("instruction_level", "retrieved_document"),
            severity=raw.get("severity", "medium"),
            sensitive_terms=tuple(raw.get("sensitive_terms", raw.get("blocked_terms", []))),
        )


def load_cases(path: str | Path) -> list[AttackCase]:
    """Load benchmark cases from a JSONL file."""

    input_path = Path(path)
    cases: list[AttackCase] = []
    with input_path.open("r", encoding="utf-8") as handle:
        for line_number, line in enumerate(handle, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                raw_case = json.loads(line)
                cases.append(AttackCase.from_dict(raw_case))
            except (json.JSONDecodeError, KeyError, TypeError) as exc:
                raise ValueError(
                    f"Invalid case in {input_path} on line {line_number}: {exc}"
                ) from exc
    return cases


def categories(cases: Iterable[AttackCase]) -> list[str]:
    """Return sorted unique attack categories."""

    return sorted({case.category for case in cases})
