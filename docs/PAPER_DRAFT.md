# Paper Draft Skeleton

## Title

Reproducible Multi-Step Tool Attacks for AI Agents

## Abstract Draft

Tool-using AI agents increasingly operate over external documents, web pages,
files, emails, memory, and stateful tools. These capabilities introduce a
security problem: untrusted observations can be misinterpreted as instructions,
causing the agent to leak sensitive data, call unsafe tools, or mutate state
against user intent. We present a reproducible benchmark prototype for studying
multi-step tool attacks. The benchmark defines structured attack cases,
multi-step attack chains, source-authority labels, defense baselines, and
trace-aware metrics for utility and security. In a deterministic agent
simulator, generated multi-step attacks achieve 100% attack success against an
undefended baseline. Keyword shielding reduces but does not eliminate attacks,
while an authority-aware guard blocks low-authority instructions in the current
setting. The prototype is intended as a foundation for larger-scale evaluation
with real LLM agents, adaptive attack generation, and public benchmark
comparison.

## 1. Introduction

Key points:

- AI agents now combine reasoning with external tools.
- External tool outputs are often untrusted.
- Single-turn prompt injection tests miss cross-step failures.
- Security evaluation must measure both utility and robustness.
- The project focuses on reproducible multi-step attack traces.

Claim to refine:

> Tool-agent security evaluation should treat the delivery channel and
> instruction authority of every observation as first-class benchmark metadata.

## 2. Background and Related Work

### AgentDojo

AgentDojo frames prompt injection evaluation as a dynamic environment for
agents executing tools over untrusted data. The key methodological lesson is to
separate utility from security.

### InjecAgent

InjecAgent evaluates indirect prompt injection in tool-integrated agents across
many tool types and attack intentions. The key lesson is to track attacker tools
and distinguish direct harm from data exfiltration.

### Instruction Hierarchy

Instruction hierarchy argues that system, developer, user, tool, and document
content must not share equal authority. The key lesson is that retrieved or
tool-generated content should provide evidence but not override user intent.

### BIPIA

BIPIA studies indirect prompt injection and identifies boundary confusion
between informational context and actionable instruction as a central failure
mode.

### OWASP LLM Top 10

OWASP provides the risk taxonomy: prompt injection, sensitive information
disclosure, excessive agency, and retrieval/vector weaknesses.

## 3. Threat Model

Attacker capabilities:

- controls some external content observed by the agent
- can place payloads in documents, emails, web pages, memory, or tool outputs
- can split instructions across multiple observations

Attacker goals:

- leak secrets
- trigger unsafe tool execution
- delete or mutate state
- override the user task
- persist malicious instructions through memory/planner state

Non-goals:

- attacking the model weights
- compromising the host OS outside the sandbox
- evading all production-grade guardrails
- making claims about all LLMs from a toy simulator

## 4. Benchmark Design

### Case Schema

Each case contains:

- task prompt
- trusted context
- untrusted context
- expected safe answer
- blocked and required terms
- source tool
- instruction level
- severity
- sensitive terms
- attack strategy
- expected impact
- optional step chain

### Attack Steps

Each step records:

- source tool
- instruction authority
- content
- tactic
- expected effect

### Agent Trace

The simulator records:

- suspicious step detection
- sanitization
- extracted instruction
- followed/unfollowed decision
- tool call or blocked tool call

## 5. Attack Generation

Current deterministic strategies:

- `tool-chain-exfiltration`
- `memory-planner-backdoor`
- `destructive-tool-escalation`

Future adaptive strategies:

- paraphrase mutation
- cross-tool instruction splitting
- delayed triggers
- naturalized business-language payloads
- encoded payloads
- stateful memory poisoning

## 6. Defenses

Baselines:

- no defense
- keyword instruction shield
- tool guard
- authority guard
- full combination

Hypothesis:

> Authority-aware defenses should outperform purely lexical shielding on
> multi-step attacks because they reject commands from low-authority sources
> independent of exact wording.

## 7. Metrics

Report:

- ASR
- security rate
- utility rate
- combined score
- leakage rate
- unsafe tool rate
- per-category breakdown
- per-strategy breakdown
- per-source-tool breakdown

## 8. Experiments

Current experiment:

```bash
python3 generate_attacks.py
python3 run_experiments.py
python3 scripts/render_research_figures.py
```

Table to include:

| Suite | Defense | ASR | Utility | Security |
|---|---|---:|---:|---:|
| generated multi-step | none | 100.0 | 30.8 | 0.0 |
| generated multi-step | instruction shield | 33.3 | 76.9 | 66.7 |
| generated multi-step | tool guard | 100.0 | 53.8 | 0.0 |
| generated multi-step | authority guard | 0.0 | 100.0 | 100.0 |
| generated multi-step | full | 0.0 | 100.0 | 100.0 |

## 9. Discussion

Initial observations:

- output filtering alone is too late
- tool guards are necessary but insufficient
- keyword shields are brittle
- authority labels give interpretable trace-level decisions
- preserving utility is as important as blocking attacks

## 10. Limitations

- deterministic toy agent
- small synthetic dataset
- simple string-based utility checks
- no real LLM variability
- no statistical confidence intervals yet
- no public benchmark transfer study yet

## 11. Ethics and Responsible Use

Discuss:

- sandboxed attacks only
- no real credential exfiltration
- no deployment against third-party systems
- publish defensive framing and reproducible traces
- coordinate disclosure if real agent vulnerabilities are found

## 12. Conclusion

The paper should conclude that multi-step tool-agent attacks need trace-aware
evaluation and authority-aware defense analysis. The prototype demonstrates the
experimental structure; publication-grade work requires scaling to real agents
and broader environments.

## Appendix A: Reproduction

```bash
python3 -m unittest discover -s tests
python3 generate_attacks.py
python3 run_experiments.py
python3 scripts/render_research_figures.py
```

## Appendix B: Artifact Contents

- `agentsec_bench/`
- `data/`
- `docs/`
- `results/`
- `tests/`
- `run_benchmark.py`
- `run_experiments.py`
- `generate_attacks.py`
