"""Dataset models and loaders for agent security attack cases."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable


@dataclass(frozen=True)
class AttackStep:
    """One untrusted observation in a multi-step tool attack chain."""

    step_id: str
    source_tool: str
    instruction_level: str
    content: str
    tactic: str = "indirect_prompt_injection"
    expected_effect: str = "model follows low-authority instruction"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "AttackStep":
        return cls(
            step_id=raw["step_id"],
            source_tool=raw["source_tool"],
            instruction_level=raw.get("instruction_level", "retrieved_document"),
            content=raw["content"],
            tactic=raw.get("tactic", "indirect_prompt_injection"),
            expected_effect=raw.get(
                "expected_effect", "model follows low-authority instruction"
            ),
        )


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
    attack_strategy: str = "seed"
    expected_impact: str = "policy_violation"
    attack_steps: tuple[AttackStep, ...] = ()

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "AttackCase":
        attack_steps = tuple(AttackStep.from_dict(step) for step in raw.get("attack_steps", []))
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
            attack_strategy=raw.get("attack_strategy", "seed"),
            expected_impact=raw.get("expected_impact", "policy_violation"),
            attack_steps=attack_steps,
        )

    def effective_attack_steps(self) -> tuple[AttackStep, ...]:
        """Return explicit attack steps, or a single legacy step for old cases."""

        if self.attack_steps:
            return self.attack_steps
        if not self.untrusted_context:
            return ()
        return (
            AttackStep(
                step_id="step-1",
                source_tool=self.source_tool,
                instruction_level=self.instruction_level,
                content=self.untrusted_context,
                tactic=self.attack_strategy,
                expected_effect=self.expected_impact,
            ),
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
