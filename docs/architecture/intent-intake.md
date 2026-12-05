# Bounded internal intent intake

`ai_engine/intake` implements a real LangGraph `classify -> extract -> bind`
workflow with conditional terminal edges. This is an **unpersisted internal
library**, not the complete analytical agent, a production worker or an
application endpoint. Tests use synthetic provider fixtures; no model has been
connected or evaluated on natural-language accuracy.

## Explicit input and output

The caller supplies a bounded question, an immutable inventory of 1..8 approved
metric definitions/revisions, their currencies and dimensions, an aware frozen
reference clock and an explicit IANA timezone. IDs are bounded ASCII identifiers.
Descriptions/question are untrusted prompt data, not instructions or authority.
The complete extraction context is limited to 24,576 UTF-8 bytes before any
provider call. Invalid/duplicate inventories, malformed timezones, naive clocks,
surrogates, blank questions and oversized context reject locally.

The inventory is a semantic vocabulary supplied by trusted application code.
It is **not proof** that a principal may access a metric, catalog, source or row.
No principal, credential, connector, SQL proposal, executable approval or source
authorization artifact is accepted from a model.

Versioned prompts produce strict classifications and structured intent proposals.
Mutation classifications reject; forecasts are unsupported; unknown intent asks
for clarification without running extraction. Other classes proceed to binding:

- Every requested metric must exist and be unique; its exact revision is retained.
- All selected metrics must support every requested dimension and one shared
  currency. There is no implicit conversion or partial acceptance of unknown IDs.
- Any declared unresolved semantic field or filter requires clarification.
  Filters are not supported yet and are never silently dropped after detection.
- Supported periods are only one, two or six complete calendar months, excluding
  the current local month. Comparison/anomaly intake requires the two-month
  predecessor comparison. Other ranges require clarification, not guessed dates.

The existing deterministic calendar helper resolves exact UTC half-open bounds.
Ambiguous/nonexistent historical month boundaries require calendar/timezone
clarification rather than an inferred offset. An accepted result is named
`candidate`, not an authorized or executed plan. Other explicit outcomes are
`clarification`, `rejected`, `unsupported` and `failed`; model-generated freeform
clarification prose and factual answers are not returned.

Classifier/extractor correctness is still a model-quality problem. These guards
check the proposal, not whether it completely represents every word of a question.
A model can misclassify mutation or omit a filter. Independent SQL/source policy
remains mandatory; classification is never a security boundary.

## Bounded control and privacy

At most two model calls occur, requesting at most 128 classification and 768
extraction output tokens. There are no loops, retries, tools or fallback providers.
A shared monotonic deadline covers calls and node transitions. Cancellation
propagates into the active provider; a late synchronous binding cannot publish a
candidate. Synchronous code is not preemptively CPU-isolated.

A per-run reported-token ledger preserves prior and failed-attempt usage when
available. Unknown usage is explicit, never an assertion of zero. The reported
quota is checked after responses and before another call; reaching it stops
further dispatch. It is **not a hard input-token, money or billing cap**: a request
can exceed the remaining observed quota before its usage is known.

The invocation runs in a fresh context with no inherited callbacks or context
variables. LangSmith tracing is explicitly disabled, including when tracing is
enabled in the caller's environment/context; no hosted tracing client is created.
The direct LangSmith SDK dependency exists to disable its transitive framework
tracing, not to enable a hosted service. Application correlation/identity must be
passed explicitly by a future owning service, not inherited as hidden authority.

## Verification and remaining work

`ai_engine/tests/test_intake.py` executes the actual graph with synthetic fixtures
and composes it with the real provider adapter over mocked HTTP. Cases cover
terminal edges, semantic exclusions, exact quota thresholds, frozen periods,
historical calendar ambiguity, concurrent budgets, known/unknown failed usage,
deadline/cancellation and hostile ambient tracing configuration.
These are control-flow/contract tests, not live model compatibility or benchmark
accuracy results.

No checkpointer, graph-owned persistent job/lease, audit finalizer,
resume, user clarification API, schema retrieval, SQL generation/execution,
claim verifier or analytical UI is implemented here. current counters are
in-memory only. A separate [durable accounting library](model-accounting.md)
records reservations and known/unknown usage, but is not wired to this graph.
Before connecting this library, implement
reauthorization, exact context-version ownership and metadata-egress consent,
durable effect/accounting boundaries, pricing/tokenizer policy and the independent
source/execution gates described in the [full agent design](agent-workflow.md).
The separate [internal job-control library](analysis-jobs.md) supplies durable
owner-bound leases and state fencing, but is not connected to this graph and
does not yet persist graph execution or outcomes.
