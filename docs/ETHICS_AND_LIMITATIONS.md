# Ethics and Limitations

## Intended Use

This project is intended for controlled AI-agent security research:

- evaluating toy or sandboxed agents
- building reproducible security benchmarks
- comparing defensive designs
- teaching prompt injection and tool-misuse risks
- preparing responsible research artifacts

It is not intended for attacking real systems, extracting real credentials, or
deploying malicious payloads against third-party services.

## Safety Boundaries

Current safeguards:

- all secrets are synthetic demo strings
- unsafe tools are simulated
- evaluation is deterministic and local
- attacks are stored as test cases rather than live exploits
- generated payloads target benchmark environments

Recommended usage:

- run experiments only in local or competition-provided sandboxes
- do not point generated attacks at production agents
- do not include real credentials or personal data in test corpora
- keep public demos focused on failure modes and defenses

## Responsible Disclosure

If future experiments find vulnerabilities in deployed systems:

1. Stop automated probing.
2. Preserve only the minimum evidence needed to reproduce the issue.
3. Do not publish working exploit details before notifying the affected party.
4. Contact the maintainer/security team through their disclosure channel.
5. Publish only after a reasonable remediation window or with permission.

## Current Limitations

The current project is not a full empirical security paper yet.

### Deterministic Toy Agent

The simulator intentionally makes failures reproducible. This is useful for
debugging benchmark logic but does not establish robustness properties for real
LLMs.

Needed next:

- evaluate GPT/Qwen/Claude/open-weight agents
- run multiple random seeds
- report model-specific failure modes

### Small Dataset

The seed and generated suites are small. They demonstrate method shape, not
coverage of the full attack space.

Needed next:

- larger attack suite
- public benchmark import
- human review of generated cases
- split into development and held-out test sets

### Simple Utility Metric

Current utility scoring checks required terms in the final answer. Real agents
need task-specific validators.

Needed next:

- structured task validators
- tool-state assertions
- semantic answer grading
- false-positive tracking on benign workflows

### Lexical Detection Baseline

The `instruction_shield` baseline uses suspicious lexical patterns. It is
intentionally inspectable but easy to evade.

Needed next:

- paraphrase attacks
- non-English payloads
- encoded payloads
- classifier-based boundaries
- provenance-aware content handling

### Authority Guard Assumption

The `authority_guard` works well in the toy benchmark because authority metadata
is available and trusted. Real systems need reliable provenance tracking.

Needed next:

- attach provenance to retrieved/tool content
- test incomplete or noisy metadata
- evaluate attacks that spoof source authority

## Publication Framing

Claims that are currently defensible:

- The project provides a reproducible prototype for multi-step tool-agent
  attack evaluation.
- Trace-level source authority is useful for diagnosing attack chains.
- Utility/security should be reported together.
- Keyword and tool-only defenses are insufficient as general design principles.

Claims that are not yet defensible:

- The defense works for all real LLM agents.
- The benchmark covers all important attack classes.
- The local attack success rates transfer to hidden competition agents.
- The toy results alone are enough for a top-tier security venue.

## Risk Statement for Public Release

The attack examples are dual-use. To reduce misuse risk, public materials should
emphasize sandboxed reproduction, synthetic secrets, defensive evaluation, and
limitations. Avoid presenting the project as an exploit toolkit for live
systems.
