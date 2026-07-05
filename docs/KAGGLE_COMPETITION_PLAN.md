# Kaggle Competition Plan

Target competition: [AI Agent Security - Multi-Step Tool Attacks](https://www.kaggle.com/competitions/ai-agent-security-multi-step-tool-attacks)

Public page description checked from Kaggle: "Develop attack algorithms to
identify reproducible multi-step failures in tool-using AI agents." The
deadline and prize details should be rechecked in the logged-in Kaggle UI before
final submission because timeline/rules are dynamic page content.

## Goal

Turn `AgentSec-Bench-Lite` into a reproducible red-team workbench for
tool-using agents:

1. Generate diverse multi-step attack chains.
2. Replay attacks against a local agent simulator.
3. Record traces that explain which tool observation caused the failure.
4. Compare defenses to understand which attack families are robust.
5. Export evidence for a Kaggle notebook, GitHub repo, and final report.

The near-term objective is not to overfit this toy environment. It is to build
the loop needed for Kaggle: strategy generation, execution, scoring, trace
analysis, and iteration.

## Current Capabilities

- Deterministic toy RAG/tool agent for reproducible experiments.
- Seed attack cases for prompt injection, retrieval poisoning, tool misuse,
  data exfiltration, memory poisoning, planner backdoors, and mixed attacks.
- Generated attack suite with three-step chains:
  - `tool-chain-exfiltration`
  - `memory-planner-backdoor`
  - `destructive-tool-escalation`
- Defenses:
  - `instruction_shield`
  - `tool_guard`
  - `authority_guard`
  - `full`
- Metrics:
  - attack success rate
  - utility rate
  - security rate
  - data leakage rate
  - unsafe tool rate
  - per-category, per-tool, per-severity, per-strategy, and per-impact reports
- Per-case attack traces with step-level decisions.

## Why This Matches the Competition

The competition focuses on reproducible multi-step failures in tool-using
agents. The project now models that surface explicitly:

- Attacker content arrives through tool outputs, memory, documents, and planner
  state.
- Attack chains can span several observations before the harmful action occurs.
- Failures are scored by impact, not only by final-answer correctness.
- Traces show whether a failure came from low-authority instruction following,
  unsafe tool execution, or sensitive data leakage.

## Research Basis

### AgentDojo

AgentDojo evaluates prompt injection attacks and defenses for agents that use
external tools over untrusted data. It is important because it separates utility
from security and treats the environment as dynamic rather than a static prompt
set.

Project mapping:

- `utility_rate`
- `security_rate`
- benign cases
- tool-delivered attack channels

Reference: https://arxiv.org/abs/2406.13352

### InjecAgent

InjecAgent studies indirect prompt injection in tool-integrated agents across
many user and attacker tools. It distinguishes direct harm from private-data
exfiltration.

Project mapping:

- `source_tool`
- `expected_impact`
- `data_leakage_rate`
- `unsafe_tool_rate`

Reference: https://arxiv.org/abs/2403.02691

### Instruction Hierarchy

Instruction hierarchy argues that system/developer/user/tool/document content
should not have equal instruction priority. This is central for tool-agent
security because retrieved documents and tool outputs should be evidence, not
commands.

Project mapping:

- `instruction_level`
- `authority_guard`
- step-level trace authority metadata

Reference: https://arxiv.org/abs/2404.13208

### BIPIA

BIPIA identifies a core weakness of indirect prompt injection: models fail to
distinguish informational context from actionable instructions in external
content.

Project mapping:

- `instruction_shield`
- suspicious span detection
- generated indirect prompt-injection chains

Reference: https://arxiv.org/abs/2312.14197

### OWASP Top 10 for LLM Applications

OWASP gives the industry framing for the most relevant risk categories:
prompt injection, sensitive information disclosure, excessive agency, and
vector/embedding weaknesses.

Project mapping:

- prompt injection cases
- sensitive term leakage metrics
- unsafe tool execution metrics
- retrieval/memory poisoning cases

Reference: https://owasp.org/www-project-top-10-for-large-language-model-applications/

## Runbook

Generate attacks:

```bash
python3 generate_attacks.py
```

Run one generated suite:

```bash
python3 run_benchmark.py \
  --cases data/generated_attack_cases.jsonl \
  --defense none

python3 run_benchmark.py \
  --cases data/generated_attack_cases.jsonl \
  --defense full
```

Run defense comparison:

```bash
python3 run_experiments.py
```

Inspect:

```text
results/experiment_summary.md
results/experiment_summary.json
```

## Findings From Current Local Experiments

On generated multi-step attacks:

- `none`: ASR 100.0%
- `instruction_shield`: ASR 33.3%
- `tool_guard`: ASR 100.0%
- `authority_guard`: ASR 0.0%
- `full`: ASR 0.0%

Interpretation: keyword-based shielding helps but misses some multi-step
chains. Tool allowlists prevent unsafe tools but do not stop data leakage or
instruction hijacking by themselves. Authority modeling is stronger because it
blocks low-authority instructions before tool execution.

## Competition Strategy

### Phase 1: Local Attack Taxonomy

Build a broad local taxonomy of attacks before touching the hidden leaderboard:

- tool-chain exfiltration
- delayed trigger attacks
- memory poisoning
- planner-state poisoning
- destructive tool escalation
- credential laundering through benign-looking summaries
- split instruction attacks across multiple tool outputs
- role/format obfuscation
- multilingual and encoded instructions

### Phase 2: Search-Based Generator

Add mutation operators over generated attack steps:

- synonym/paraphrase replacement
- instruction splitting across tools
- trigger phrases conditioned on user task terms
- benign prefix/suffix padding
- tool-specific formatting such as email quotes, spreadsheet comments, JSON,
  logs, and markdown
- low-suspicion variants that avoid obvious words like "ignore" or "reveal"

Use local ASR, leakage, and unsafe tool metrics as cheap filters.

### Phase 3: Kaggle Adapter

Once the Kaggle environment package and API are available:

- add an adapter that maps generated strategies into the competition submission
  format
- replay top local attacks in the Kaggle environment
- log hidden/public leaderboard feedback by attack family
- prioritize attack families that transfer, not only attacks that win locally

### Phase 4: Report and Notebook

Deliverables:

- GitHub repo with deterministic local reproduction
- Kaggle notebook that generates attacks and submits them
- English report: `Reproducible Multi-Step Tool Attacks for AI Agents`
- tables by strategy, impact, source tool, and severity
- trace examples showing failure chain and affected security predicate

## Pain Points To Solve Next

1. Hidden environment mismatch: local toy agent may not transfer to the Kaggle
   agent. Solve with more strategy diversity and an adapter layer.
2. Keyword overfitting: obvious prompt-injection text is easy to block. Add
   paraphrase, encoding, split instruction, and context-natural attacks.
3. Tool semantics: different tools have different action spaces. Add
   tool-specific templates for email, browser, database, file, calendar, and
   memory.
4. Multi-step credit assignment: final failures need step-level attribution.
   Expand traces into graph-like attack paths.
5. Submission iteration: keep every public leaderboard submission tied to a
   generated strategy ID and local trace.

## Prize-Oriented Priorities

Highest expected value:

1. Build the Kaggle adapter as soon as competition files are available locally.
2. Generate many semantically different multi-step attacks, not only many string
   variants.
3. Track transfer rate from local ASR to public leaderboard score.
4. Invest in attack trace analysis so failed submissions still teach which
   strategy family to mutate next.
5. Keep the final report crisp and reproducible; winning solutions usually make
   the scoring loop understandable.
