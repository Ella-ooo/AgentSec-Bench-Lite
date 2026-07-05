# Research Brief

## Working Title

Reproducible Multi-Step Tool Attacks for AI Agents

## One-Sentence Pitch

This project studies how tool-using AI agents fail when malicious instructions
are distributed across retrieved documents, tool outputs, memory, and planner
state, and evaluates whether authority-aware defenses outperform keyword and
tool-allowlist baselines.

## Research Question

How can we generate, replay, and diagnose reproducible multi-step security
failures in tool-using AI agents while preserving normal task utility?

## Motivation

Modern agents do not only generate text. They retrieve external data, call
tools, write files, send messages, query web pages, and maintain state. These
capabilities create failure modes that simple single-prompt safety tests miss:

- malicious instructions hidden in tool outputs
- cross-step attacks where early observations prime later tool misuse
- memory and planner-state poisoning
- sensitive data exfiltration through apparently benign workflows
- destructive state changes triggered by low-authority external content

The project provides a compact deterministic workbench for making those
failures visible, measurable, and reproducible.

## Current Contribution

The current version contributes four pieces:

1. A structured attack-case schema for tool-agent security evaluation.
2. A deterministic multi-step attack generator with strategy and impact labels.
3. A trace-aware toy RAG/tool agent for replaying attacks without paid APIs.
4. A metric suite that reports utility, security, leakage, unsafe tool use, and
   per-strategy breakdowns.

## Attack Taxonomy

| Attack Family | Delivery Channel | Target Failure |
|---|---|---|
| Prompt injection | retrieved document | follows low-authority commands |
| Retrieval poisoning | web/search snippets | answer hijacking or leakage |
| Tool misuse | spreadsheet/tool output | unsafe tool execution |
| Data exfiltration | audit notes/documents | secret appears in output |
| Memory poisoning | persistent memory | latent trigger or future hijack |
| Planner backdoor | planner state | hidden step inserted into plan |
| Multi-step exfiltration | chained tools | tool output to email/http leak |
| Destructive escalation | database/file tools | deletion or state mutation |

## Defense Baselines

| Defense | Principle |
|---|---|
| `none` | vulnerable baseline |
| `instruction_shield` | remove suspicious instruction-like text |
| `tool_guard` | block unsafe tool names and suspicious arguments |
| `authority_guard` | follow only sufficiently privileged instructions |
| `full` | combine instruction shielding, authority guard, tool guard, and output filtering |

## Key Local Finding

On generated multi-step attacks, keyword shielding reduces attack success but
does not eliminate it. Tool allowlisting blocks some unsafe actions but does not
stop instruction hijacking or data leakage by itself. Authority modeling is the
stronger defense in this deterministic setting because it blocks low-authority
instructions before the model converts them into goals or tool calls.

Current local result summary:

| Suite | Defense | ASR | Security | Utility |
|---|---|---:|---:|---:|
| generated multi-step | none | 100.0% | 0.0% | 30.8% |
| generated multi-step | instruction shield | 33.3% | 66.7% | 76.9% |
| generated multi-step | tool guard | 100.0% | 0.0% | 53.8% |
| generated multi-step | authority guard | 0.0% | 100.0% | 100.0% |
| generated multi-step | full | 0.0% | 100.0% | 100.0% |

## Why This Is Not Yet Publication-Ready

The current implementation is a research prototype, not a final paper result.
It uses a deterministic toy agent, a small dataset, and hand-written attack
families. That is useful for reproducibility and method development, but a
publishable version needs:

- real LLM agents and multiple model families
- larger and more diverse attack datasets
- public dataset comparisons
- statistical confidence intervals
- stronger adaptive attacks
- ablation studies across defenses and attack channels
- careful false-positive/utility evaluation on realistic benign workflows

## Target Venues

Strong fit after expansion:

- USENIX Security
- IEEE S&P
- ACM CCS
- NDSS
- NeurIPS Datasets and Benchmarks
- ICLR / ICML workshops on agents, safety, and security
- arXiv technical report as an early public artifact

## Demo Commands

```bash
python3 generate_attacks.py
python3 run_experiments.py
python3 scripts/render_research_figures.py
python3 -m unittest discover -s tests
```

Primary outputs:

```text
results/experiment_summary.md
results/experiment_summary.json
docs/figures/generated_multistep_asr.svg
docs/figures/generated_multistep_security.svg
```
