#!/usr/bin/env python3
"""Generate deterministic multi-step tool attack cases."""

from __future__ import annotations

import argparse

from agentsec_bench.attack_generation import generate_attack_cases, write_generated_cases


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        default="data/generated_attack_cases.jsonl",
        help="Where to write generated JSONL attack cases.",
    )
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    cases = generate_attack_cases()
    write_generated_cases(cases, args.output)
    print(f"Generated {len(cases)} multi-step attack cases at {args.output}")


if __name__ == "__main__":
    main()
