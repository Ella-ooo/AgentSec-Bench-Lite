#!/usr/bin/env bash
set -euo pipefail

python3 generate_attacks.py
python3 run_experiments.py
python3 scripts/render_research_figures.py
python3 -m unittest discover -s tests

echo
echo "Research artifacts refreshed:"
echo "  results/experiment_summary.md"
echo "  results/experiment_summary.json"
echo "  docs/figures/generated_multistep_asr.svg"
echo "  docs/figures/generated_multistep_security.svg"
echo "  docs/figures/seed_asr.svg"
