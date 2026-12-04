# ADR 0003: Versioned semantics, bounded agents and programmatic evidence

Status: **Proposed; awaiting Phase 0 approval.**

## Context

A syntactically valid query may still answer the wrong question. Join fan-out,
unapproved revenue definitions, stale schemas and unsupported causal narratives
can all produce convincing but incorrect business answers. Provider abstraction
and evaluation must measure the product, not just model fluency.

## Decision

Store immutable schema/metric versions and owner-approved semantic definitions.
Record metric grain, date basis, currency, rounding, relationships and business
synonyms. Inferred relationships are candidates, not automatically trusted joins.
Start retrieval with authorized lexical/description/metric matching and verified
relationship expansion; introduce embeddings only after measuring benefit.

Use explicit LangGraph nodes and typed state for intent, planning, SQL, validation,
execution, result checks, analysis, chart selection and evidence verification.
Support clarification and durable approval pauses, shared repair/deadline budgets
and explicit partial outcomes. No open-ended autonomous tool loop.

Provider adapters expose typed structured-output capabilities and usage, not SDK
types inside domain services. Schema/evidence egress is controlled per source.
Provider errors and unavailable usage remain visible; do not silently substitute
mock answers or unknown costs with zero.

Compute numeric facts deterministically from executed, digest-bound results.
Require claim-level evidence and typed chart specifications. Constrain factual
narrative where it cannot be programmatically verified. Investigation output
describes contribution, not causality absent a causal method.

Implement a >=100-case versioned benchmark with independent reference
calculations, reproducible seed/clock, typed result comparison and held-out cases.
Report deterministic outcome scores separately from any supplemental LLM judge.
Never fabricate results or use model self-confidence as correctness evidence.

See [agent workflow](../architecture/agent-workflow.md) for node contracts and
[system design](../architecture/system-design.md) for demo metric definitions,
comparison denominators and evaluation manifests.

## Alternatives

| Alternative | Why not initially |
|---|---|
| One general agent with arbitrary tools | Hard to bound, authorize, reproduce and diagnose |
| Entire source schema in every prompt | Context cost, irrelevant retrieval and unnecessary disclosure |
| Infer business formulas from column names | Ambiguous metrics become false facts |
| Similar column names imply joins | Does not establish keys, cardinality or business meaning |
| SQL-string exact-match score only | Penalizes equivalent SQL and misses reference/intent mistakes |
| LLM judge as sole correctness oracle | Correlated model errors and weak numeric/authorization guarantees |
| Narrative first, citations appended afterward | Citations may be unrelated to the actual asserted claim |
| Mandatory semantic embeddings immediately | Additional cost and attack surface without a measured baseline |

## Consequences

Clarification and abstention may reduce apparent answer rate but improve trust.
Metric ownership and reference datasets require genuine domain work. Numeric
verification does not prove unrestricted natural-language semantics; limit
claim shapes and expose caveats. Multi-step analysis may end partial when budget,
quality or execution fails; no claim that unexecuted steps succeeded.

The proposed demo revenue ledger/allocation semantics need explicit approval.
They are not automatically definitions for a future customer's business.
Benchmark scores and performance remain "not run" until reproducible executions.

## Validation and revisit trigger

Test every graph branch, frozen-period follow-ups, schema/grant drift, fan-out,
refund allocation, empty/partial data, hostile retrieved content and unsupported
claims. Compare prompt/provider configurations on pinned cases and report actual
failure categories, latency/usage and missing measurements. Revisit retrieval
or model routing based on measured accuracy/cost trade-offs, not popularity.
