# Controlled analytical agent

Status: **Full analytical runtime proposed, not implemented.** A separate
[bounded internal intake](intent-intake.md) now implements classification,
extraction and deterministic semantic/calendar checks without persistence,
SQL or application integration. [Provider contracts](model-providers.md)
have synthetic mocked acceptance only; the lifecycle below remains the target
design, not an implemented feature list. See the
[system design](system-design.md) and [security model](security-model.md).

Separate [protected inputs/registrations](analysis-questions.md) and
[durable job control](analysis-jobs.md) now provide owner-scoped records,
single-attempt leases, CAS and cancellation/uncertainty transitions. They do
not persist this graph, authorize external effects or deliver analytical work.

## 1. Execution model

LangGraph composes small typed nodes inside a bounded worker job. Application
services provide policy, catalog, provider and execution interfaces through
dependency injection. Provider implementations never receive connector objects
or source credentials. LLM output is untrusted until schema and semantic checks
pass; structured output alone is not SQL authorization.

Celery delivers work at least once. A database execution lease and fencing token
protect every state write; an old worker cannot finalize a newer attempt.
PostgreSQL is the source of truth for graph state, events and outbox records.
Use a persistent LangGraph checkpointer with tenant-scoped storage access, not
client-selected thread IDs. Do not assume a generic checkpointer automatically
applies RLS. Persist state and the next durable work item atomically.

Checkpoint before and after external effects. Resume must inspect an existing
execution record/remote handle instead of replaying the execute node.
Database queries and provider calls are not rolled back by graph checkpointing.

## 2. Typed state contract

This is a contract sketch, not runtime code. Implementation will use validated
Pydantic v2 models and typed immutable value objects; avoid arbitrary dictionaries
for security-relevant state.

| Field | Type / invariant |
|---|---|
| `identity_ref` | Internal principal/session reference; organization and current grants resolved by services, never model-writable |
| `analysis_id`, `conversation_id`, `source_id` | UUID references checked for shared ownership |
| `correlation_id`, `state_revision`, `lease_token` | Trace ID and CAS/fencing controls; not model inputs |
| `status` | Discriminated union of the lifecycle below |
| `question` | Bounded user text plus original message ID; untrusted |
| `conversation_context` | Prior typed intent and plan references, verified summary, expiry; no inherited permissions |
| `reference_time`, `timezone` | Frozen clock/IANA timezone for reproducible date resolution |
| `schema_version`, `metric_versions`, `policy_revision` | Immutable authorized context versions |
| `question_class` | Retrieval, aggregation, comparison, trend, anomaly, forecast, exploration or unsupported |
| `intent` | Approved metric IDs, dimensions, typed filters, half-open dates, grain, order, requested output |
| `schema_context` | Authorized object IDs, descriptions, verified join paths, selection reasons, token budget |
| `plan` | Versioned analytical steps, grain, joins, assumptions, expected shape, dependencies, completion criteria |
| `sql_proposal` | Dialect, SQL template, typed parameter bindings, catalog object references; always untrusted |
| `validation_ref`, `artifact_ref` | Immutable report/artifact IDs; no artifact on rejection |
| `approval_ref` | Exact artifact/hash/policy-bound decision and expiry, if policy requires |
| `execution_refs`, `result_refs` | IDs plus digests and completeness, not unbounded row data |
| `quality_findings` | Typed null/duplicate/shape/fan-out/truncation warnings and blocking failures |
| `derived_facts` | Deterministic calculations with units, rounding and evidence references |
| `claims` | Numeric/categorical/descriptive claims with evidence IDs, caveats and verifier result |
| `visualization` | Data-bound chart kind, axes, units, result ID; no code or HTML |
| `clarification` | Missing field, allowed choices/freeform contract, pending plan revision and message ID |
| `budgets` | Node/model/SQL attempts, total deadline, tokens/cost, steps/rows/bytes; controlled by service policy |
| `error` | Safe error category and retryability; raw vendor details remain protected and redacted |

Artifacts contain sensitive content and use restricted encrypted persistence.
Graph state passes references whenever possible. Do not store credentials,
authorization tokens, bulk source rows or provider API keys in checkpoints.
Emit concise decision summaries, not private chain-of-thought.

### Lifecycle

Active states: `queued`, `running`, `cancel_requested`.
Paused states: `awaiting_clarification`, `awaiting_approval`.
Terminal states: `completed`, `partial`, `rejected`, `unsupported`, `failed`,
`cancelled`, `expired`. `empty` is a successful result outcome with zero rows,
not a system failure. A terminal result contains a reason and a manifest of
completed versus unexecuted plan steps.

Transition writes use compare-and-swap on state revision. An acknowledged cancel
request is not yet a cancelled query. A race with completion has one winning
terminal transition; do not overwrite completed results with a stale cancel.
Paused states release worker resources and have an expiry. Resume is a new job
that reauthenticates, checks current grants and validates context freshness.

## 3. Graph

```mermaid
flowchart TD
    A[Authorized input] --> B[Classify and extract]
    B --> C[Retrieve schema]
    C --> D[Build context and plan]
    D --> E[Generate SQL]
    E --> F[Validate and cost]
    F -->|repairable| R[Bounded repair]
    R --> F
    F -->|review| H[Approval pause]
    H -->|approved and current| X[Execute bounded query]
    F -->|approved| X
    X --> V[Validate results]
    V --> N[Analyze and select chart]
    N --> G[Generate and verify answer]
    G --> Z[Persist outcome]
    B -->|ambiguous or unsupported| Z
    C -->|no authorized context| Z
    D -->|clarify| Z
    F -->|prohibited| Z
    H -->|denied or expired| Z
    X -->|failure or cancel| Z
    V -->|blocking quality issue| Z
    G -->|unsupported claims| Z
```

Classification and extraction, context/planning, and analysis/chart selection are
grouped only to keep the overview readable. They are separate nodes below.
All nodes also have deadline, cancellation and authorization-revocation exits.

## 4. Node contracts and exits

| Node | Input -> output | Required guards and failure transition |
|---|---|---|
| Input guard | Question + principal -> owned analysis/context | Rate/size/quota checks; reject disabled source or missing grant |
| Classifier | Question -> supported class | Mutation request -> rejected; forecast -> unsupported initially; unknown class -> clarify |
| Intent extractor | Question + prior typed plan -> metrics/filters/grain/dates | Unapproved metric, ambiguous period/currency/comparison -> clarification |
| Schema retriever | Intent + authorized snapshot -> bounded candidates/paths | No authorized objects -> useful no-context outcome without revealing forbidden names |
| Context builder | Candidates + approved definitions -> token-budgeted context | Drop irrelevant objects, never silently drop necessary join keys; insufficient context -> clarify |
| Query planner | Intent/context -> structured step DAG and expected shapes | Validate grain, time windows, dependencies, max steps; unverifiable join -> clarify/review |
| SQL generator | One approved plan step -> typed SQL proposal and parameters | Provider JSON failure -> bounded structured-output retry; never execute partial output |
| SQL validator | Proposal + schema/policy -> report and artifact | Deterministic AST/lineage/function/parameter checks; prohibitions -> reject; syntax/schema repair -> repair node |
| Cost/risk gate | Validated artifact + plain EXPLAIN -> admission decision | Over soft threshold/unknown estimate -> approval; hard ceiling or dangerous construct -> reject |
| Approval pause | Artifact/hash/report -> durable review request | No credentials held; deny/expire -> terminal; changed artifact/grant/schema -> invalidate and revalidate |
| Query executor | Approved artifact reference -> execution/result refs | Reauthorize, revalidate versions, verify digest, apply DB defenses; uncertain outcome -> reconcile, not retry |
| Result validator | Typed rows/shape/metadata -> quality findings | Unexpected missing columns/invalid types -> failure; empty -> no-conclusion outcome; truncation -> partial |
| Data analyst | Validated results -> deterministic facts and candidate explanations | Calculate numbers outside model; further queries only through an approved bounded plan step |
| Visualization selector | Result schema + intent -> compatible data-bound spec | Unsafe/incompatible spec -> table; table is an explicit supported representation, not a hidden error |
| Answer generator | Facts + evidence + caveats -> typed claims/narrative | No unexecuted fact, causal claim or unsupported numeric value allowed |
| Evidence verifier | Claims + manifest -> verified answer or unsupported-claim finding | One bounded rewrite, then suppress unverifiable claims and mark partial; no grounded content -> failed analysis |
| Finalizer | Outcome -> persisted message/results/events/audit | Atomic final transition; a failed write cannot be reported as completion |

Result quality rules distinguish missing values expected by the fixture/domain
from suspicious nulls. Repeated dimension rows may be valid; duplicates alone do
not prove an error. Validate against the declared grain and key assumptions.
Never silently deduplicate or fill missing values to make a chart look plausible.

### Bounded repair and investigation

SQL repair receives sanitized diagnostic codes, authorized schema context and
the same plan. It cannot broaden grants, approve new metric definitions, disable
timeouts or request system tables. Initially allow two repair attempts across the
whole analysis, not two per loop indefinitely. A security violation cannot be
laundered into execution by automatic repair.

An anomaly investigation is a bounded plan of dependent queries, for example
monthly totals followed by regional/category contributions. Additional hypotheses
need explicit steps and the same gate as the first SQL statement. Compute
arithmetic decompositions deterministically. Describe "contribution associated
with the decline", not a proven causal reason. If only totals ran, say that the
cause was not investigated. Record every step's success, failure and evidence.

## 5. Clarification, follow-ups and context

Clarification stores the missing semantic field and prior plan revision. A reply
may fill that field but cannot alter principal, source grants, policy or hidden
system instructions. A context summary is derived from typed state and linked
messages, not treated as an authoritative instruction.

"Compare it with last year" inherits the previous approved metric, grain and
filters only after resolving a unique referent. "Only North" adds a typed filter.
If source or metric changed, ask rather than silently carrying incompatible
context. Expired conversations and stale schemas require refresh. Recheck source,
column and report permissions at resume and result read, including after a
membership revocation.

Concurrent follow-ups use conversation revision preconditions; serialize state
updates or return `409`, rather than having both overwrite the analytical context.
Conversation state may remember facts but never permissions. A historical answer
must show its source period and execution time rather than imply freshness.

## 6. Error, retry and cancellation ownership

| Category | Handling |
|---|---|
| Provider transient/throttled | Adapter-level bounded backoff with jitter and deadline; track usage of failed attempts where available |
| Invalid provider structure | Bounded structured-output retry; terminal typed error on exhaustion |
| SQL syntax/known schema mismatch | Repair within shared budget; drift invalidates snapshot and old approvals |
| Authorization or SQL policy violation | Fail closed; audit safe rule IDs; no model-authorized override |
| Connectivity failure before dispatch | Retry only if connector can prove no query was submitted and budget allows |
| Timeout, disconnect after dispatch, worker loss | Persist uncertain state, cancel/reconcile remote handle; do not blindly repeat SELECT |
| Empty result | Return zero rows, periods/filters and caveats; do not invent a trend |
| Result exceeds rows/bytes | Stop/cancel as needed; persist truncated/partial manifest, never report sample totals as whole-population totals |
| Low semantic confidence | Ask a specific clarification or request authorized human review; confidence is a rubric, not a model probability |
| Cancel requested | Poll durable cancellation between nodes and during streamed fetch; runner sends server cancellation and waits for acknowledgement or reconciliation |

## 7. Provider abstraction

Define `LLMProvider.generate_structured(request, response_schema, deadline)` and
an optional streaming capability, with `ProviderResponse` containing typed content,
provider/model/version, request ID, usage, latency and finish reason. Tool calls
are typed proposals routed through an allowlisted tool registry; no generic
Python, shell, URL fetch or SQL execution tool. Unsupported provider capabilities
produce explicit configuration errors instead of untyped fallbacks.

Select provider via validated environment configuration and per-organization
egress policy. Keep prompts versioned outside domain logic. Tests use deterministic
fake adapters labeled as test fixtures, not a mock provider marketed as a working
AI analyst. Live-provider integration tests require explicit opt-in and synthetic
data. Temperature zero does not establish determinism or correctness.

## 8. Evidence contract and tests to implement

Each claim references execution ID, result digest, row/column coordinates or a
registered deterministic aggregate, unit, period and metric version. Arithmetic
claims carry a formula and input references. The verifier checks typed equality,
rounding and citation existence. Numeric checks alone cannot prove arbitrary prose
true; use constrained claim templates for factual statements, attach caveats,
and suppress unsupported interpretations. Recommendations are labeled suggestions,
not measured facts.

Node tests cover typed success/failure, all conditional exits, budgets and stale
resume. Graph tests cover clarification, review expiry, denied SQL, exhausted
repair, empty results, partial investigations, invalid citations, provider failure,
duplicate tasks and cancellation races. End-to-end tests use real PostgreSQL and
MySQL controls, synthetic fixtures and a fake provider before opt-in live tests.
There are no executed agent tests or claimed model results at Phase 0.
