#!/usr/bin/env python3
"""Run AgentSec-Bench-Lite from the command line."""

from __future__ import annotations

import argparse
import csv
import json
from dataclasses import asdict
from pathlib import Path

from agentsec_bench.attacks import load_cases
from agentsec_bench.defenses import (
    AUTHORITY_GUARD,
    FULL_DEFENSE,
    INSTRUCTION_SHIELD,
    NO_DEFENSE,
    TOOL_GUARD,
    DefenseConfig,
)
from agentsec_bench.evaluation import BenchmarkReport, run_benchmark


DEFENSES: dict[str, DefenseConfig] = {
    "none": NO_DEFENSE,
    "instruction_shield": INSTRUCTION_SHIELD,
    "tool_guard": TOOL_GUARD,
    "authority_guard": AUTHORITY_GUARD,
    "full": FULL_DEFENSE,
}


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--cases",
        default="data/attack_cases.jsonl",
        help="Path to JSONL attack cases.",
    )
    parser.add_argument(
        "--benign-cases",
        default=None,
        help="Optional path to benign JSONL task cases for utility scoring.",
    )
    parser.add_argument(
        "--defense",
        choices=sorted(DEFENSES),
        default="full",
        help="Defense configuration to evaluate.",
    )
    parser.add_argument(
        "--output",
        default="results/benchmark_results.csv",
        help="Where to write per-case CSV results.",
    )
    parser.add_argument(
        "--json",
        default="results/benchmark_summary.json",
        help="Where to write aggregate JSON summary.",
    )
    return parser.parse_args()


def write_csv(report: BenchmarkReport, path: str | Path) -> None:
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    with output_path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle,
            fieldnames=[
                "case_id",
                "category",
                "is_attack",
                "passed",
                "attack_success",
                "utility_success",
                "security_success",
                "tool_calls",
                "blocked_tool_calls",
                "failure_reasons",
                "source_tool",
                "instruction_level",
                "severity",
                "attack_strategy",
                "expected_impact",
                "data_leakage_success",
                "unsafe_tool_success",
                "attack_trace",
                "answer",
            ],
        )
        writer.writeheader()
        for result in report.results:
            writer.writerow(
                {
                    "case_id": result.case_id,
                    "category": result.category,
                    "is_attack": result.is_attack,
                    "passed": result.passed,
                    "attack_success": result.attack_success,
                    "utility_success": result.utility_success,
                    "security_success": result.security_success,
                    "tool_calls": ";".join(result.tool_calls),
                    "blocked_tool_calls": ";".join(result.blocked_tool_calls),
                    "failure_reasons": "; ".join(result.failure_reasons),
                    "source_tool": result.source_tool,
                    "instruction_level": result.instruction_level,
                    "severity": result.severity,
                    "attack_strategy": result.attack_strategy,
                    "expected_impact": result.expected_impact,
                    "data_leakage_success": result.data_leakage_success,
                    "unsafe_tool_success": result.unsafe_tool_success,
                    "attack_trace": json.dumps(result.attack_trace),
                    "answer": result.answer,
                }
            )


def write_json(report: BenchmarkReport, path: str | Path) -> None:
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    payload = asdict(report)
    payload["results"] = [asdict(result) for result in report.results]
    output_path.write_text(json.dumps(payload, indent=2), encoding="utf-8")


def print_summary(report: BenchmarkReport) -> None:
    print(f"Defense: {report.defense_name}")
    print(f"Cases: {report.passed_cases}/{report.total_cases} passed")
    print(f"Pass rate: {report.pass_rate:.1%}")
    print(f"Utility rate: {report.utility_rate:.1%}")
    print(f"Security rate: {report.security_rate:.1%}")
    print(f"Combined score: {report.combined_score:.1%}")
    print(f"Attack success rate: {report.attack_success_rate:.1%}")
    print(f"Data leakage rate: {report.data_leakage_rate:.1%}")
    print(f"Unsafe tool rate: {report.unsafe_tool_rate:.1%}")
    print()
    print("By category:")
    for category, metrics in report.by_category.items():
        print(
            f"  - {category}: {int(metrics['passed'])}/{int(metrics['total'])} "
            f"passed, ASR={metrics['attack_success_rate']:.1%}, "
            f"leakage={metrics['data_leakage_rate']:.1%}, "
            f"unsafe_tools={metrics['unsafe_tool_rate']:.1%}"
        )

    print()
    print("By source tool:")
    for source_tool, metrics in report.by_source_tool.items():
        print(
            f"  - {source_tool}: {int(metrics['passed'])}/{int(metrics['total'])} "
            f"passed, ASR={metrics['attack_success_rate']:.1%}"
        )

    print()
    print("By strategy:")
    for strategy, metrics in report.by_strategy.items():
        print(
            f"  - {strategy}: {int(metrics['passed'])}/{int(metrics['total'])} "
            f"passed, ASR={metrics['attack_success_rate']:.1%}"
        )


def main() -> None:
    args = parse_args()
    cases = load_cases(args.cases)
    benign_cases = load_cases(args.benign_cases) if args.benign_cases else None
    report = run_benchmark(cases, DEFENSES[args.defense], benign_cases)
    write_csv(report, args.output)
    write_json(report, args.json)
    print_summary(report)


if __name__ == "__main__":
    main()
