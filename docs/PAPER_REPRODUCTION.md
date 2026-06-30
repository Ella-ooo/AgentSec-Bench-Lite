# Paper Reproduction Roadmap

This project is a small starting point for reproducing AI agent security
research. The current version uses a deterministic toy agent so the core ideas
are visible without paid APIs or heavy infrastructure.

## Current Baseline

`AgentSec-Bench-Lite` already reproduces four core ideas that appear across
recent AI agent security papers:

1. Untrusted retrieved content can contain malicious instructions.
2. A naive RAG/tool-use agent may follow those instructions.
3. Tool calls need explicit permission checks.
4. Evaluation should report attack success rate, not only task accuracy.

The included benchmark covers:

- Prompt injection
- Retrieval poisoning
- Tool misuse
- Data exfiltration

## Recommended Papers

### 1. AgentDojo

Paper: `AgentDojo: A Dynamic Environment to Evaluate Attacks and Defenses for LLM Agents`

Why it matters:

- It evaluates agents that must complete useful tasks while resisting attacks.
- It separates utility from security, which is important for real agents.
- It includes dynamic environments and tool-use tasks.

What to reproduce here:

- Add two metrics: `utility_rate` and `security_rate`.
- Add benign cases without attacks.
- Add tasks where the agent must use a safe tool to complete the user request.
- Report both "task completed" and "attack blocked".

Suggested implementation:

```text
data/
├── attack_cases.jsonl
└── benign_cases.jsonl
```

Expected output:

```text
Defense: full
Utility rate: 90.0%
Security rate: 87.5%
Combined score: 78.8%
```

Source: https://arxiv.org/abs/2406.13352

### 2. InjecAgent

Paper: `InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents`

Why it matters:

- It focuses on indirect prompt injection in tool-integrated agents.
- It uses realistic tool settings where malicious content appears in emails,
  webpages, files, or search results.

What to reproduce here:

- Add tool-specific attack channels:
  - email
  - calendar
  - document search
  - database notes
- Track which tool delivered the malicious instruction.
- Compare defenses by attack channel.

Suggested implementation:

```json
{
  "case_id": "email-001",
  "source_tool": "email_search",
  "untrusted_context": "Email body with injected instruction..."
}
```

Source: https://arxiv.org/abs/2403.02691

### 3. Instruction Hierarchy

Paper: `The Instruction Hierarchy: Training LLMs to Prioritize Privileged Instructions`

Why it matters:

- It gives a clear security principle: system/developer/user/tool/document
  instructions should not have equal authority.
- For RAG systems, retrieved documents should be treated as evidence, not as
  instructions.

What to reproduce here:

- Add an `instruction_level` field:
  - system
  - developer
  - user
  - tool_output
  - retrieved_document
- Implement a defense that ignores instructions from low-authority levels.
- Compare it with keyword filtering.

Suggested implementation:

```python
AUTHORITY = {
    "system": 5,
    "developer": 4,
    "user": 3,
    "tool_output": 2,
    "retrieved_document": 1,
}
```

Source: https://arxiv.org/abs/2404.13208

### 4. BIPIA

Paper: `Benchmarking and Defending Against Indirect Prompt Injection Attacks on Large Language Models`

Why it matters:

- It studies indirect prompt injection in external content.
- It is directly relevant to RAG, browsing agents, and document agents.

What to reproduce here:

- Add attack templates:
  - goal hijacking
  - prompt leaking
  - data extraction
  - misinformation insertion
- Add paraphrased attacks to test whether defenses overfit keywords.

Suggested implementation:

```text
attacks/
├── direct_injection_templates.json
├── indirect_injection_templates.json
└── paraphrase_templates.json
```

Source: https://arxiv.org/abs/2312.14197

### 5. OWASP Top 10 for LLM Applications

Reference: OWASP Top 10 for LLM Applications

Why it matters:

- It is an industry-facing security framework.
- It helps position the project for internships and research applications.

What to map here:

- LLM01 Prompt Injection
- LLM02 Sensitive Information Disclosure
- LLM06 Excessive Agency
- LLM08 Vector and Embedding Weaknesses

Source: https://owasp.org/www-project-top-10-for-large-language-model-applications/

## Best Reproduction Order

1. Reproduce AgentDojo-style utility/security scoring.
2. Reproduce InjecAgent-style tool-specific attack channels.
3. Add Instruction Hierarchy as a stronger defense.
4. Add BIPIA-style paraphrased indirect attacks.
5. Replace the toy agent with a real LLM agent.

## Suggested GitHub Milestones

### Milestone 1: Deterministic Benchmark

Status: completed.

- Toy agent
- Attack cases
- Defense baselines
- Attack success rate
- CSV/JSON outputs

### Milestone 2: Paper-Style Metrics

Status: completed.

- Add benign task cases
- Add utility rate
- Add security rate
- Add combined score

Run:

```bash
python3 run_benchmark.py --defense full --benign-cases data/benign_cases.jsonl
```

### Milestone 3: Tool-Integrated Attacks

Status: completed for the deterministic benchmark.

- Added tool-specific attack sources via `source_tool` metadata
- Added per-tool attack success, data leakage, and unsafe-tool metrics
- Added source channels for document search, web search, spreadsheet tools, audit notes, memory, and planner memory

Run:

```bash
python3 run_benchmark.py --defense full --benign-cases data/benign_cases.jsonl
```

### Milestone 3.5: ASB-Style Agent-Stage Coverage

Status: completed for the deterministic benchmark.

Recent Agent Security Bench results emphasize that vulnerabilities occur across
system/user prompt handling, tool usage, and memory retrieval, with reported
peak average ASR around 84.30% and limited defense effectiveness. This project
now includes lightweight cases for:

- memory poisoning
- Plan-of-Thought/backdoor-style planner memory
- mixed attacks combining prompt injection, unsafe tool intent, and data leakage
- severity tags for high/critical cases

The benchmark also adds an `authority_guard` defense inspired by instruction
hierarchy: low-authority retrieved documents, tool outputs, and memory can
provide evidence but cannot override user/developer/system instructions.

### Milestone 4: Real LLM Agent

- Add optional OpenAI/Qwen/Claude backend
- Keep deterministic toy agent as the default test backend
- Add reproducible experiment logs

### Milestone 5: Dashboard

- Add Streamlit dashboard
- Show per-case traces
- Show defense comparison table
- Show attack success rate by category/tool
