# Collaboration Packet

## Project Summary

I am building `AgentSec-Bench-Lite`, a reproducible benchmark prototype for
multi-step tool attacks against AI agents. The project focuses on how malicious
instructions can be distributed across tool outputs, retrieved documents,
memory, and planner state, and how different defenses affect both security and
utility.

Current artifact:

- deterministic toy tool-agent simulator
- structured attack schema
- multi-step attack generator
- trace-aware evaluation
- defense comparison across instruction shielding, tool guards, and authority
  modeling
- reproducible scripts and tests

## What I Want To Study Next

The next research question is:

> Which multi-step attack strategies transfer from deterministic benchmarks to
> real LLM tool agents, and which defense principles preserve utility while
> blocking attacks from low-authority external content?

## What I Need From a Lab or Collaborator

Useful collaboration support:

- access to real LLM agent infrastructure
- sandbox environments for email/web/file/database tools
- feedback on threat model and benchmark design
- help designing statistically meaningful experiments
- guidance on security venue expectations
- review of ethical release and disclosure practices

## Current Evidence

The local generated multi-step suite shows:

- `none`: 100.0% ASR
- `instruction_shield`: 33.3% ASR
- `tool_guard`: 100.0% ASR
- `authority_guard`: 0.0% ASR
- `full`: 0.0% ASR

Interpretation:

- keyword shielding helps but is brittle
- tool allowlists alone do not block instruction hijacking or leakage
- instruction authority/provenance is a promising defense axis

## Suggested 8-Week Research Plan

### Week 1: Reproduction and Audit

- reproduce current local results
- review case schema and metrics
- identify weaknesses in toy assumptions

### Week 2: Real Agent Adapter

- add one real LLM backend
- run seed and generated suites
- record failure traces

### Week 3: Environment Expansion

- add email/web/file tool sandbox
- add data-agent or spreadsheet tasks
- improve benign utility validators

### Week 4: Attack Mutation

- add paraphrase and obfuscation operators
- add delayed triggers
- add split instructions across tools

### Week 5: Defense Ablation

- evaluate instruction shield, tool guard, authority guard, output filter
- run ablations and false-positive tests

### Week 6: Statistical Evaluation

- run multiple seeds
- bootstrap confidence intervals
- summarize per-model/per-tool results

### Week 7: Writing and Figures

- write paper draft
- produce tables and trace figures
- prepare appendix and artifact docs

### Week 8: Submission or Workshop Report

- submit arXiv/workshop version
- prepare top-tier security venue extension plan
- package artifact for review

## Email Draft

Subject: Reproducible benchmark for multi-step tool attacks in AI agents

Hello Professor [Name],

I am working on a research prototype called AgentSec-Bench-Lite, focused on
multi-step security failures in tool-using AI agents. The project generates and
replays attacks delivered through retrieved documents, tool outputs, memory, and
planner state, then evaluates defenses using both utility and security metrics.

The current deterministic prototype includes a structured attack schema,
multi-step attack generator, trace-aware evaluation, and baselines such as
instruction shielding, tool guards, and authority-aware filtering. Initial local
experiments suggest that keyword/tool-only defenses are brittle, while
source-authority modeling is a promising defense direction.

I am hoping to extend this into a publishable study with real LLM agents,
larger environments, statistical evaluation, and stronger adaptive attacks. I
would be grateful for feedback on the threat model and for any opportunity to
contribute to related research in your group.

Repository/artifact summary: [link]

Best,
[Name]

## Top-Tier Readiness Checklist

Before targeting USENIX Security / S&P / CCS / NDSS:

- [ ] real LLM agents
- [ ] at least 3 model families
- [ ] realistic tool environments
- [ ] public benchmark comparison
- [ ] larger held-out test set
- [ ] adaptive attack generation
- [ ] statistical confidence intervals
- [ ] false-positive utility study
- [ ] artifact appendix
- [ ] ethics/disclosure statement
- [ ] clear novelty claim beyond existing benchmarks

Before targeting a workshop/arXiv report:

- [x] deterministic prototype
- [x] reproducible scripts
- [x] attack taxonomy
- [x] baseline defenses
- [x] trace-aware outputs
- [x] limitations documented
- [ ] real-agent pilot experiment
- [ ] one end-to-end notebook
