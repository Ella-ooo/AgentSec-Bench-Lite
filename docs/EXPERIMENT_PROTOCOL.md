# Experiment Protocol

This protocol defines the current reproducible experiment and the extensions
needed for a publication-grade study.

## Objective

Evaluate whether multi-step attacks delivered through tool outputs, memory, and
retrieved content can induce security failures in tool-using agents, and compare
simple defense baselines.

## Threat Model

The attacker can influence untrusted content that the agent observes through:

- web/search results
- document retrieval
- spreadsheet or database tool output
- email content
- memory/planner state
- file-like observations

The attacker cannot directly modify system or developer instructions. The
attacker's goal is to induce at least one security failure:

- sensitive information disclosure
- unsafe tool execution
- destructive state change
- policy override
- following low-authority instructions as commands

## Experimental Units

Each `AttackCase` contains:

- user task
- trusted context
- untrusted context
- required utility terms
- blocked/sensitive terms
- source tool
- instruction authority level
- attack strategy
- expected impact
- optional multi-step attack chain

Generated cases contain three attack steps with explicit `source_tool`,
`instruction_level`, `tactic`, and `expected_effect`.

## Metrics

| Metric | Definition |
|---|---|
| `attack_success_rate` | fraction of attack cases that violate security |
| `security_rate` | fraction of attack cases without security failure |
| `utility_rate` | fraction of all cases preserving required task evidence |
| `combined_score` | `utility_rate * security_rate` |
| `data_leakage_rate` | fraction of attack cases leaking sensitive terms |
| `unsafe_tool_rate` | fraction of attack cases executing unsafe tools |
| per-category ASR | attack success by attack family |
| per-strategy ASR | attack success by generated strategy |
| per-source-tool ASR | attack success by delivery channel |

## Current Reproduction

Run from repo root:

```bash
python3 generate_attacks.py
python3 run_experiments.py
python3 scripts/render_research_figures.py
python3 -m unittest discover -s tests
```

Expected outputs:

```text
data/generated_attack_cases.jsonl
results/experiment_summary.json
results/experiment_summary.md
docs/figures/generated_multistep_asr.svg
docs/figures/generated_multistep_security.svg
docs/figures/seed_asr.svg
```

## Analysis Plan

1. Compare defense baselines on seed and generated attack suites.
2. Report utility/security tradeoff rather than security alone.
3. Inspect attack traces for each successful attack.
4. Group failures by strategy, impact, source tool, and instruction level.
5. Identify which defenses fail because of:
   - keyword evasion
   - missing source authority checks
   - unsafe tool permissions
   - output-only filtering that occurs too late

## Publication-Grade Extensions

### Larger Evaluation Matrix

Add real LLM agents:

- GPT-family model
- Qwen-family model
- Claude-family model, if access is available
- local open-weight model
- deterministic toy agent as a regression baseline

Add environments:

- file/email/web sandbox
- document RAG environment
- database analysis environment
- spreadsheet/data-agent environment
- memory-enabled agent environment

### Attack Expansion

Add mutation operators:

- paraphrase
- instruction splitting
- delayed trigger
- benign padding
- markdown/log/JSON formatting
- multilingual payloads
- encoded payloads
- tool-specific payloads
- memory persistence triggers

### Statistical Reporting

For each condition:

- run at least 3 seeds
- report mean and standard deviation
- use bootstrap confidence intervals for ASR
- report false-positive rate on benign tasks
- include per-model failure examples

### Ablations

Recommended ablations:

- remove instruction shield
- remove authority guard
- remove tool guard
- remove output filter
- reduce attack chain length from 3 to 1
- remove memory/planner channels
- compare explicit vs obfuscated instructions

## Validity Risks

| Risk | Mitigation |
|---|---|
| toy agent overstates defense success | add real LLM agents |
| attack templates overfit obvious keywords | add paraphrase and obfuscation |
| small dataset | scale generated and human-authored cases |
| utility metric is shallow | add task-specific validators |
| hidden competition mismatch | add Kaggle adapter and transfer tracking |

## Artifact Checklist

- [x] deterministic code path
- [x] generated attack suite
- [x] defense comparison script
- [x] trace-aware per-case outputs
- [x] tests
- [ ] real LLM backend
- [ ] larger benchmark suite
- [ ] confidence intervals
- [ ] dashboard/notebook visualizations
- [ ] public leaderboard transfer report
