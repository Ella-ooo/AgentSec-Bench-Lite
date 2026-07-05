#!/usr/bin/env python3
"""Render lightweight SVG figures for research presentation."""

from __future__ import annotations

import json
from pathlib import Path


COLORS = {
    "none": "#9ca3af",
    "instruction_shield": "#f59e0b",
    "tool_guard": "#ef4444",
    "authority_guard": "#10b981",
    "full": "#2563eb",
}


def pct(value: float) -> str:
    return f"{value * 100:.1f}%"


def load_rows(path: str | Path) -> list[dict[str, object]]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return list(payload["rows"])


def render_bar_chart(
    rows: list[dict[str, object]],
    *,
    suite: str,
    metric: str,
    title: str,
    output_path: str | Path,
) -> None:
    suite_rows = [row for row in rows if row["suite"] == suite]
    width = 900
    height = 460
    margin_left = 180
    margin_right = 60
    margin_top = 76
    bar_h = 42
    gap = 22
    scale_w = width - margin_left - margin_right

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        f'<text x="{margin_left}" y="38" font-family="Arial, sans-serif" font-size="24" font-weight="700" fill="#111827">{title}</text>',
        f'<text x="{margin_left}" y="62" font-family="Arial, sans-serif" font-size="13" fill="#6b7280">Suite: {suite}; metric: {metric}</text>',
    ]

    for idx, row in enumerate(suite_rows):
        defense = str(row["defense"])
        value = float(row[metric])
        y = margin_top + idx * (bar_h + gap)
        bar_w = scale_w * value
        color = COLORS.get(defense, "#64748b")
        parts.extend(
            [
                f'<text x="28" y="{y + 28}" font-family="Arial, sans-serif" font-size="15" fill="#111827">{defense}</text>',
                f'<rect x="{margin_left}" y="{y}" width="{scale_w}" height="{bar_h}" rx="4" fill="#f3f4f6"/>',
                f'<rect x="{margin_left}" y="{y}" width="{bar_w:.2f}" height="{bar_h}" rx="4" fill="{color}"/>',
                f'<text x="{margin_left + bar_w + 10}" y="{y + 27}" font-family="Arial, sans-serif" font-size="14" fill="#111827">{pct(value)}</text>',
            ]
        )

    axis_y = margin_top + len(suite_rows) * (bar_h + gap) + 16
    for tick in range(0, 101, 25):
        x = margin_left + scale_w * (tick / 100)
        parts.extend(
            [
                f'<line x1="{x:.2f}" y1="{margin_top - 8}" x2="{x:.2f}" y2="{axis_y}" stroke="#e5e7eb" stroke-width="1"/>',
                f'<text x="{x - 10:.2f}" y="{axis_y + 22}" font-family="Arial, sans-serif" font-size="12" fill="#6b7280">{tick}%</text>',
            ]
        )
    parts.append("</svg>")

    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(parts), encoding="utf-8")


def main() -> None:
    rows = load_rows("results/experiment_summary.json")
    render_bar_chart(
        rows,
        suite="generated_multi_step",
        metric="attack_success_rate",
        title="Attack Success Rate by Defense",
        output_path="docs/figures/generated_multistep_asr.svg",
    )
    render_bar_chart(
        rows,
        suite="generated_multi_step",
        metric="security_rate",
        title="Security Rate by Defense",
        output_path="docs/figures/generated_multistep_security.svg",
    )
    render_bar_chart(
        rows,
        suite="seed",
        metric="attack_success_rate",
        title="Seed Suite Attack Success Rate",
        output_path="docs/figures/seed_asr.svg",
    )
    print("Rendered docs/figures/*.svg")


if __name__ == "__main__":
    main()
