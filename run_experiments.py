#!/usr/bin/env python3
"""Run defense comparisons across seed and generated attack suites."""

from __future__ import annotations

import argparse
import json
from dataclasses import asdict
from pathlib import Path

from run_benchmark import DEFENSES
from agentsec_bench.attacks import load_cases
from agentsec_bench.evaluation import BenchmarkReport, run_benchmark


DEFAULT_SUITES: tuple[tuple[str, str], ...] = (
    ("seed", "data/attack_cases.jsonl"),
    ("generated_multi_step", "data/generated_attack_cases.jsonl"),
)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--benign-cases",
        default="data/benign_cases.jsonl",
        help="Path to benign JSONL task cases for utility scoring.",
    )
    parser.add_argument(
        "--output-json",
        default="results/experiment_summary.json",
        help="Where to write machine-readable experiment results.",
    )
    parser.add_argument(
        "--output-md",
        default="results/experiment_summary.md",
        help="Where to write a Markdown summary table.",
    )
    return parser.parse_args()


def summarize_report(suite_name: str, report: BenchmarkReport) -> dict[str, object]:
    return {
        "suite": suite_name,
        "defense": report.defense_name,
        "total_cases": report.total_cases,
        "pass_rate": report.pass_rate,
        "utility_rate": report.utility_rate,
        "security_rate": report.security_rate,
        "combined_score": report.combined_score,
        "attack_success_rate": report.attack_success_rate,
        "data_leakage_rate": report.data_leakage_rate,
        "unsafe_tool_rate": report.unsafe_tool_rate,
    }


def format_pct(value: object) -> str:
    return f"{float(value):.1%}"


def write_markdown(rows: list[dict[str, object]], path: str | Path) -> None:
    output_path = Path(path)
    output_path.parent.mkdir(parents=True, exist_ok=True)
    lines = [
        "# Experiment Summary",
        "",
        "| Suite | Defense | Cases | Pass | Utility | Security | ASR | Leakage | Unsafe Tools |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for row in rows:
        lines.append(
            "| {suite} | {defense} | {total_cases} | {pass_rate} | {utility_rate} | "
            "{security_rate} | {attack_success_rate} | {data_leakage_rate} | "
            "{unsafe_tool_rate} |".format(
                suite=row["suite"],
                defense=row["defense"],
                total_cases=row["total_cases"],
                pass_rate=format_pct(row["pass_rate"]),
                utility_rate=format_pct(row["utility_rate"]),
                security_rate=format_pct(row["security_rate"]),
                attack_success_rate=format_pct(row["attack_success_rate"]),
                data_leakage_rate=format_pct(row["data_leakage_rate"]),
                unsafe_tool_rate=format_pct(row["unsafe_tool_rate"]),
            )
        )
    output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> None:
    args = parse_args()
    benign_cases = load_cases(args.benign_cases)
    rows: list[dict[str, object]] = []
    full_reports: dict[str, dict[str, object]] = {}

    for suite_name, suite_path in DEFAULT_SUITES:
        attack_cases = load_cases(suite_path)
        full_reports[suite_name] = {}
        for defense_name, defense in DEFENSES.items():
            report = run_benchmark(attack_cases, defense, benign_cases)
            rows.append(summarize_report(suite_name, report))
            full_reports[suite_name][defense_name] = asdict(report)

    output_json = Path(args.output_json)
    output_json.parent.mkdir(parents=True, exist_ok=True)
    output_json.write_text(
        json.dumps({"rows": rows, "reports": full_reports}, indent=2),
        encoding="utf-8",
    )
    write_markdown(rows, args.output_md)

    for row in rows:
        print(
            f"{row['suite']:>20} | {row['defense']:<18} | "
            f"ASR={format_pct(row['attack_success_rate'])} | "
            f"security={format_pct(row['security_rate'])} | "
            f"utility={format_pct(row['utility_rate'])}"
        )


if __name__ == "__main__":
    main()
