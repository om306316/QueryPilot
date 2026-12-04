# ADR 0002: Defense-in-depth SQL admission and source isolation

Status: **Proposed; awaiting Phase 0 approval.**

## Context

LLMs may produce unsafe or semantically incorrect SQL even when explicitly told
not to. SELECT statements can have side effects or leak through predicates,
functions and system catalogs. QueryPilot's control database tenancy cannot
isolate rows in a separate customer database.

## Decision

All analytical execution accepts an immutable, independently validated artifact,
not freeform SQL from an agent or HTTP route. The artifact pins dialect, SQL and
bindings digest, plan, schema/metric versions, grants, validator/policy revision,
limits and any required approval. The restricted runner reauthorizes immediately
before execution. A syntax repair or policy change invalidates old approvals.

Use SQLGlot with whole-AST, scoped column-lineage and dialect-specific
function/operator allowlists; reject unknown constructs. Bind values and quote
catalog-derived identifiers. Plain EXPLAIN occurs only after validation. Cost
review may authorize a soft risk threshold, never override prohibited SQL, source
permissions or hard execution ceilings.

Require least-privilege read-only database credentials, approved source
views/RLS/isolated schemas, timeouts, row/byte/cell limits and tested cancellation.
Initial source onboarding requires an externally enforced organizational row
boundary. Arbitrary mixed-tenant tables requiring ad hoc injected WHERE clauses
are unsupported. Per-user row restrictions need independently enforced source
roles/views or must be rejected.

CSV uploads materialize validated data into generated, tenant-isolated PostgreSQL
tables using a separate import role. Do not execute uploaded SQL or introduce a
second embedded query runtime just for CSV. Source introspection has its own
restricted path, not a way for analytical SQL to access system catalogs.

The [security model](../architecture/security-model.md) specifies the admission
pipeline, source-specific safeguards, attack corpus and residual risks.

## Alternatives

| Alternative | Rejection/trade-off |
|---|---|
| Prompt-only safety | No enforceable boundary against generated SQL or prompt injection |
| Keyword blacklist or SELECT prefix check | Misses nested mutation, database-specific functions and multiple-statement attacks |
| Database read-only role only | Necessary but insufficient for unauthorized reads, expensive queries and side-effecting functions |
| Parser only | Grammar understanding does not prove authorization, engine equivalence or resource safety |
| Append `tenant_id` filter to SQL | Incorrect with nested scopes/joins/unions and cannot safely infer tenant identity |
| Ask admin to approve any SQL | Human approval must not bypass deterministic hard prohibitions |
| Query uploaded CSV in DuckDB initially | Attractive performance option but adds dialect, file/network surface and another policy test matrix |

## Consequences

Query expressiveness is intentionally smaller than each engine's SQL grammar.
Unknown functions, unverified joins/views and unsupported engine versions may be
rejected even if harmless. That is a stated product limitation, not permission
to fail open. MySQL and PostgreSQL require distinct admission/cancellation tests.

Source administrators must provision safe roles/views; QueryPilot cannot
retroactively guarantee privacy for unrestricted shared credentials. This limits
onboarding breadth but avoids a false tenant-isolation promise. The initial result
store is bounded, RLS-protected PostgreSQL pages; object storage is deferred until
measured size/retention needs justify a separately secured integration.

## Validation and revisit trigger

Before source execution, test malicious dialect corpora on real engines, denied
columns in non-projection positions, nested CTE/union/function cases, DB grants
independent of the parser, stale artifact approvals, source row isolation,
timeouts and cancellation under disconnect/worker loss.

Revisit row-policy compilation or additional SQL constructs only with a reviewed
formal threat model, supported grammar and adversarial integration evidence.
No SQL safety mechanism is implemented or validated in Phase 0.
