# QueryPilot system design

Status: **Design approved for all phases on 2026-12-04.**
Implementation proceeds through verification gates; see the
[current tracker](../IMPLEMENTATION_STATUS.md) for what actually exists.

## 1. Current state and scope

Initial Phase 0 repository inspection found one tracked file, `README.md`, containing the product
name, and one initial commit. There are no application modules, dependencies,
migrations, tests, deployment assets, datasets, or measured benchmarks at that
time. This document defines the intended design, not an implementation inventory;
it does not certify implemented controls.

QueryPilot is a conversational analytics product for business analysts, managers,
data engineers, and organization administrators. Its distinguishing contract is:
an answer is an analysis of authorized, actually executed results, not an
unverified model assertion. Ambiguous business definitions require clarification.
An investigation can stop as partial and must say which questions remain untested.

Phase 0 delivers this proposal, the [agent workflow](agent-workflow.md),
[security model](security-model.md), [ADRs](../decisions/), and
[implementation tracker](../IMPLEMENTATION_STATUS.md). The user subsequently
approved all phases and the proposed defaults, including demo ledger semantics,
local authentication, source-enforced isolation, managed CSV and bounded result
storage. No repeated phase approvals are required. Forecasting is classified but initially
unsupported: it requires a separately approved statistical method and evaluation,
not extrapolation by a language model.

## 2. Architecture

Choose a **modular monolith with separately deployed workers**, not microservices.
FastAPI owns transport and dependency wiring; application services own use cases;
repositories own persistence. `ai_engine` is an importable Python package with no
FastAPI dependency. Workers invoke the same services, and never invoke HTTP route
handlers internally. PostgreSQL is authoritative for state; Redis is a broker and
short-lived coordination/cache, never the only record of a job.

```mermaid
flowchart LR
    U[React client] --> E[Nginx TLS edge]
    E --> A[FastAPI API]
    A --> I[Identity and policy]
    A --> P[(Control PostgreSQL)]
    A --> Q[Redis and Celery]
    Q --> W[Worker runtime]
    W --> G[LangGraph engine]
    G --> C[Versioned catalog]
    C --> P
    G --> L[LLM adapter]
    G --> V[SQL policy gate]
    V --> X[Isolated query runner]
    X --> D[(Customer databases)]
    X --> S[(CSV PostgreSQL)]
    W --> O[Telemetry and audit]
    A --> O
```

The diagram distinguishes logical boundaries; the graph, catalog and policy gate
are modules in the worker, not additional network services. The query runner is a
separate restricted worker process/pool with source-network access; the web API
and LLM adapter do not receive source passwords. Celery routing is not itself a
security boundary: use different runtime identities, queue ACLs and network
policies. There is no tool that lets an LLM directly execute arbitrary SQL.

| Boundary/module | Responsibilities | Explicit exclusions |
|---|---|---|
| Frontend | Auth, dashboard, source/schema browser, analyst workspace, history, evaluations, admin, exports | Credentials after submission, trusted policy decisions |
| API/application services | Authenticate, authorize, validate DTOs, create jobs, stream persisted progress, manage tenants and conversations | Business logic in handlers, running expensive queries in requests |
| Catalog | Immutable schema snapshots, verified relationships, approved metric versions, bounded retrieval | Treating inferred joins as established truth |
| Agent engine | Typed planning, generation, repair, analysis and evidence assembly | Authorizing itself, changing policy or credentials |
| SQL gate | Dialect AST validation, scope/lineage, parameters, function allowlist, cost/risk reports | Trusting SQL text because a model labels it safe |
| Query runner | Reauthorize and verify execution artifact, connector lifecycle, limits, cancellation | Accepting caller-provided credentials or unvalidated SQL |
| Persistence | Tenant-owned entities, RLS, outbox, audit, versioned artifacts, bounded results | Storing business rows in schema metadata |
| Evaluation | Seeded fixtures, reference calculations, attack cases, reproducible comparisons | Reporting guessed accuracy or treating an LLM judge as ground truth |

### Question-to-answer sequence

```mermaid
sequenceDiagram
    actor User
    participant UI as React
    participant API as FastAPI
    participant DB as Control DB
    participant Worker as Graph worker
    participant LLM as LLM adapter
    participant Gate as SQL gate
    participant Runner as Query runner
    participant Source as Source DB
    User->>UI: Question and source
    UI->>API: POST /api/v1/analytics/query + idempotency key
    API->>API: Authenticate, authorize, enforce quota
    API->>DB: Save query and outbox atomically
    API-->>UI: 202 query ID and event cursor
    DB-->>Worker: Outbox relay publishes job
    Worker->>DB: Claim job and load authorized catalog versions
    Worker->>LLM: Classify, plan, generate typed proposal
    alt Ambiguous or unsupported
        Worker->>DB: Save clarification or unsupported outcome
    else Executable proposal
        Worker->>Gate: AST + bindings + immutable policy context
        Gate-->>Worker: Report and approved artifact or rejection
        alt Review threshold exceeded
            Worker->>DB: awaiting_approval with exact artifact
            User->>API: Authorized approval of unchanged artifact
            API->>DB: Record decision and resume outbox event
        end
        Worker->>Runner: Artifact ID, not arbitrary SQL
        Runner->>DB: Recheck ownership, versions, grant and cancellation
        Runner->>Source: Plain EXPLAIN then bounded read-only transaction
        Source-->>Runner: Bounded rows or classified failure
        Runner->>DB: Results, execution status and evidence manifest
        Worker->>LLM: Sanitized bounded evidence for narrative
        Worker->>DB: Verified claims, charts and final outcome
    end
    UI->>API: Read SSE events; reconnect with cursor
    API->>DB: Authorized event/result reads
    API-->>UI: Progress, SQL, evidence and final/partial result
```

Rejection and cancellation exit before execution; the sequence shows only the
successful approval path. A rejected gate never produces an executable artifact.
SSE is progress notification, not durable execution state; polling remains a
fallback. HTTP delivery acknowledgement is not proof that a query ran.

## 3. Stack and deployment decisions

Keep the requested stack: React/TypeScript/Vite, Tailwind and shadcn/ui, TanStack
Query, Zustand, Recharts, React Router, React Hook Form and Zod; Python 3.12+,
FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, PostgreSQL, Redis, Celery, LangGraph
and SQLGlot. Use synchronous source drivers in isolated worker processes initially;
API persistence uses SQLAlchemy's async support. This avoids blocking the API and
does not pretend a synchronous driver becomes cancellable through `asyncio`.

LangGraph controls bounded workflow transitions; Celery schedules durable work.
Do not let both independently own retries or queue the same node twice.
No mandatory technology deviation is proposed. Optional pgvector retrieval,
KMS-backed envelope encryption and S3-compatible result storage are extension
points. Lexical retrieval and bounded PostgreSQL result pages are the initial
baseline. There is no Kubernetes or vector database requirement.

Docker Compose will run frontend/Nginx, API, graph worker, query-runner worker,
PostgreSQL and Redis. Separate databases/roles in the local PostgreSQL instance
hold control data, CSV imports and demo business data; production separates their
instances and network policies. An optional profile runs OpenTelemetry Collector,
Prometheus and a trace backend. Compose is a development environment, not evidence
of production isolation.

## 4. Proposed repository structure

The following is the target layout, not a claim that directories or files are
implemented. Consult the tracker for current files and verification evidence. Leaf
module groups can be split when there is actual code; avoid empty scaffolding.

```text
QueryPilot/
  frontend/
    src/
      app/                       router, providers, error boundary
      components/                shared UI and shadcn components
      pages/                     auth, dashboard, workspace, history, admin, evaluations
      features/                  auth, sources, catalog, analytics, conversations
      hooks/
      services/                  typed generated API client, SSE transport
      stores/                    ephemeral UI state only
      types/
      utils/
    tests/                       Vitest, RTL, Playwright
    package.json
    package-lock.json
    vite.config.ts
    tsconfig.json
  backend/
    app/
      api/v1/                    thin endpoint adapters and dependencies
      core/                      settings, errors, lifecycle
      models/                    SQLAlchemy control-plane entities
      schemas/                   Pydantic request/response contracts
      repositories/              tenant-scoped persistence
      services/                  application use cases
      connectors/                PostgreSQL, MySQL, managed CSV
      security/                  auth, grants, crypto, execution artifacts
      middleware/                correlation, rate limits, CSRF
      workers/                   Celery tasks, outbox relay, runner
      observability/             logging, OTel, metrics
      main.py
    migrations/versions/         Alembic
    tests/                      unit, integration, isolation, API
    alembic.ini
  ai_engine/
    agents/
      graph/                     graph construction and transitions
      nodes/                     single-responsibility typed nodes
      state/                     serializable state contracts
    prompts/                     versioned templates
    schema_intelligence/         retrieval, graph, context budget
    sql/                         AST policy, lineage, bindings, reports
    evaluation/                  runner, comparators, report generation
    llm/                         provider protocols and adapters
    analytics/                   deterministic calculations and chart specs
    tests/
  datasets/
    seed/                        versioned deterministic commerce generator
    benchmarks/                  >=100 versioned cases and references
  infrastructure/
    docker/                      frontend, API, worker Dockerfiles; nginx config
    monitoring/                  collector, metrics rules, dashboards
    scripts/                     bootstrap, readiness, backup/restore
  docs/
    architecture/
      system-design.md
      agent-workflow.md
      security-model.md
    decisions/                   numbered ADRs
    api/                         generated OpenAPI and contract policy
    security/                    operational hardening and incident runbooks
    evaluations/                 actual run manifests and reports
    deployment/                  production and recovery instructions
    IMPLEMENTATION_STATUS.md
  .github/workflows/             lint, tests, typecheck, build, dependency scans
  pyproject.toml                 backend and ai_engine Python workspace
  uv.lock                       reproducible Python dependencies
  docker-compose.yml
  .env.example                  names and safe placeholders only
  README.md
  CONTRIBUTING.md
  LICENSE                       owner selects license before publication
```

Use one Python workspace and one frontend package initially. Enforce import
boundaries by tests/lint rules, not separate services. Generate TypeScript API
types from OpenAPI; Zod validates untrusted runtime inputs and structured
visualization specifications. TanStack Query owns remote state; Zustand does not
duplicate server caches.

## 5. Control-plane data model

Use UUID primary keys and UTC `timestamptz` audit fields. All tenant-owned rows
carry non-null `organization_id`; global users are the exception. Composite unique
keys `(organization_id, id)` and composite foreign keys propagate tenant ownership
through joins. PostgreSQL RLS uses a transaction-local, server-derived tenant
context; application roles cannot bypass it. A global-user lookup is an explicit,
minimal identity path, not general access without RLS.

| Entity | Important fields and constraints |
|---|---|
| `users` | `id`, normalized unique email, password hash, verification/disabled timestamps; no tenant role on user |
| `organizations` | `id`, unique slug, name, IANA timezone, default currency, retention policy, status |
| `memberships` | organization + user unique, role `ADMIN/ANALYST/VIEWER`, state, authorization version |
| `invitations` | organization, email, intended role, hashed one-use token, expiry, inviter |
| `auth_sessions` | user, active organization, refresh-family identifier, hashed rotating refresh token, expiry/revocation |
| `api_keys` | organization, creator, prefix, hashed high-entropy secret, explicit scopes, expiry/revocation |
| `data_sources` | organization, name, dialect, validated endpoint config, credential reference, network policy, status |
| `credential_versions` | source, ciphertext, wrapped data key/key version, nonce, algorithm, rotation timestamps; no DTO serialization |
| `source_grants` | source + membership, permitted schemas/tables/columns, row policy reference, access mode, revision |
| `schema_versions` | source, version, discovery job, digest, completion timestamp, active pointer published atomically |
| `catalog_tables` | schema version, schema/name, kind, description, estimated rows, classification |
| `catalog_columns` | table, ordinal, name, type, nullability, PK position, description, sensitivity |
| `catalog_indexes` | table, ordered column references, uniqueness, index kind |
| `relationships` | schema version, source/target column sets, cardinality, provenance, confidence, approval state |
| `metric_definitions` | stable metric identity, organization, owner, name, active approved version |
| `metric_versions` | metric, monotonic version, typed formula AST, grain, dimensions, date basis, currency, synonyms, approval metadata |
| `conversations` | organization, owner, source, title, expiry, context revision; no cross-tenant shared session |
| `messages` | conversation, role, content reference, parent, created time; client cannot create system/tool roles |
| `analyses` | conversation/message, actor, source, status, correlation ID, idempotency key/request hash, pinned versions, deadline |
| `analysis_steps` | analysis, monotonic event cursor, node, state transition, safe progress payload, timestamps |
| `query_plans` | analysis, revision, typed intent, required metrics, joins, assumptions, result expectations |
| `query_artifacts` | plan, SQL template, protected binding reference, dialect, AST digest, policy and schema revisions, immutable content hash |
| `validation_reports` | artifact, parsed kind, relations/columns/functions, cost estimate, violations, status, validator version |
| `query_approvals` | exact artifact digest, approver, decision, reason, expiry, policy revision; append-only decisions |
| `query_executions` | artifact, source, attempt, lease/fencing token, status, remote query handle reference, duration/rows/bytes, error category |
| `result_sets` / `result_pages` | execution, typed columns, digest, bounded page data, truncation/completeness, expiry |
| `answer_claims` | analysis, claim type, deterministic value, evidence/result-cell or aggregate reference, caveats |
| `reports` / `report_grants` | owner, versioned analysis snapshot, explicit member permissions, expiry |
| `upload_jobs` | source, generated staging identifier, bytes/rows, checksum, state and validation errors |
| `evaluation_runs` / `evaluation_cases` | org, dataset/ref hash, model/prompt versions, per-case expectations, outcomes, latency/tokens/cost |
| `audit_events` | org, actor, action, resource ID, outcome, correlation ID, redacted metadata; append-only |
| `outbox_events` | organization, aggregate ID, event ID, payload reference, publish status; written with owning transaction |

Relationships: organization has many memberships, sources, metrics and
conversations; sources have grants and immutable schema versions; each schema
version owns catalog objects; conversations have messages and analyses; analyses
have versioned plans, artifacts, executions, result sets and claims. Approvals
reference one immutable artifact, never just a conversation or question. Report
sharing grants access to the snapshot only, not the underlying source.

Indexes start with `(organization_id, created_at, id)` for cursor lists, source
and conversation foreign keys, `(analysis_id, event_cursor)`, unique idempotency
keys scoped to org/actor/operation, and claimable job/outbox state plus next-run
time. Add indexes based on measured query plans, not blanket JSONB indexing.
Unique constraints prevent duplicate execution attempts and refresh-token reuse.
JSONB is for versioned typed payloads, not a substitute for ownership keys.

Local result storage uses compressed bounded pages in a dedicated RLS-protected
table with TTL cleanup, encryption of volumes/backups and no general application
logging. Move to tenant-scoped encrypted object storage if measured load requires
it, preserving the storage interface and authorization. Source SQL and bindings
are sensitive artifacts: encrypt bindings, restrict SQL inspection, redact logs.

### Demonstration business schema and semantics

The reproducible source dataset will contain the five requested tables:
`customers(customer_id PK, name, email, region, signup_date, customer_segment)`,
`products(product_id PK, product_name, category, price, cost)`,
`orders(order_id PK, customer_id FK, order_date, status, region)`,
`order_items(item_id PK, order_id FK, product_id FK, quantity, unit_price, discount)`,
and `payments(payment_id PK, order_id FK, payment_date, payment_status,
payment_method, amount)`. Add check constraints for nonnegative amounts, positive
quantities and a bounded discount. Use decimal, never binary floats for money.
Source IDs are not control-plane tenant IDs. Each seeded demo source is a
separate authorized dataset, not a shared table requiring guessed tenant filters.

Approved, explicit demo definitions:

- All demo amounts are USD. `discount` is a fraction in `[0,1]`.
  Line value is `quantity * unit_price * (1 - discount)` rounded to cents using
  decimal half-up. Catalog prices are not historical sale prices.
- Revenue is successful captured payments, recognized at `payment_date`.
  Refunds are positive-amount refund ledger records with a refunded payment
  status, recognized at refund `payment_date`; net revenue is captures minus
  refunds. Failed/pending payments and canceled uncharged orders contribute zero.
- For product/region/segment attribution, allocate each captured/refunded payment
  proportionally to the order's discounted line values with deterministic
  largest-remainder cent allocation (item ID breaks ties). Never join unaggregated
  payment rows to line items and sum the resulting fan-out. A zero-value order
  must not have a nonzero payment in the seed.
- Average order value is captured revenue divided by the number of distinct
  orders with at least one successful capture in the same recognition period;
  refunds do not change this denominator. Customer count means distinct registered
  customers; purchasing customer count is a separate approved metric.
- Product category refund rate is refunded value divided by captured value
  attributed to the same **order cohort**, with an explicit as-of cutoff. It is
  not refund events this month divided by unrelated sales this month. Denominator
  zero returns undefined, not zero percent.
- Customer acquisition uses signup date. Inactive customers signed up before the
  cutoff and have no successful capture in the last 90 days. Organization timezone
  and a frozen reference clock determine half-open periods `[start, end)`.
  "Last six months" defaults to six complete calendar months, disclosed in the
  plan; unknown organization metrics still require clarification.

The seed fixes generator version, seed, reference clock, timezone and anomaly
manifest. It includes multiple regions/segments, seasonal patterns, March decline,
refunds, canceled orders, duplicate-risk payment multiplicity and nullable optional
attributes. Injected patterns support decomposition, not proof of real-world
causality. All sample identities are synthetic.

## 6. API contract outline

Versioned REST under `/api/v1`. Pydantic request models forbid unknown fields for
security-sensitive commands. UUID resources are still authorized; opaque IDs do
not confer access. DTOs never serialize ORM models blindly. Secrets are write-only
and absent from responses and validation error echoes.

### Common contracts

```json
{
  "data": {"id": "uuid", "status": "queued"},
  "meta": {"request_id": "uuid", "next_cursor": null}
}
```

```json
{
  "error": {
    "code": "SQL_POLICY_REJECTED",
    "message": "The query accesses a disallowed function.",
    "details": [{"rule": "FUNCTION_NOT_ALLOWED"}]
  },
  "meta": {"request_id": "uuid"}
}
```

Lists use opaque signed cursors with stable `(created_at, id)` ordering and a
bounded `limit` (default 25, max 100). Results use a result snapshot ID plus page
cursor; pagination cannot rerun SQL or recover rows omitted by a global cap.
Timestamps are RFC3339 UTC; dates have explicit source/organization timezone
semantics; decimals cross JSON as strings, with column type and currency metadata.

Use `201` for created resources, `202` for accepted jobs/cancellations, `200` for
reads and token refresh, `204` for successful logout/deletion, `400` malformed
syntax, `401` unauthenticated, `403` forbidden operations, tenant-neutral `404`
for inaccessible resource IDs, `409` state/idempotency/revision conflicts,
`413` upload too large, `422` typed validation, `429` quota and `503` unavailable
dependencies. Execution failures after `202` appear on the job resource, not as
a fictitious later HTTP response to the original request.

Long-running commands accept `Idempotency-Key`; hash the normalized request and
scope to organization/actor/operation. Replays return the original resource;
same key with a different body returns `409`. Use optimistic revision/ETag
preconditions for mutable catalog and permission updates.

| Endpoint group | Initial operations and principal contract |
|---|---|
| Auth | `POST /auth/register` `{email,password,organization_name}` atomically creates org/admin after validation; `POST /auth/login`, `/refresh`, `/logout`; `GET /auth/me`; verification/reset and active-org switching require separately documented token flows before public release |
| Organizations | `GET /organizations/me`, `GET /organizations/members`; `POST /organizations/members` creates an expiring invitation, not an arbitrary active account; `PATCH /organizations/members/{id}` manages roles with last-admin protection |
| Sources | `POST /data-sources` typed dialect/config/write-only credentials; `GET /data-sources`, `GET/DELETE /data-sources/{id}`; `POST /{id}/test` and `/{id}/sync` create jobs; deletion revokes access immediately and schedules safe cleanup |
| Grants | `GET/PUT /data-sources/{id}/grants/{membership_id}` admin-only versioned scope policies; cannot grant beyond the source connection's database privileges |
| CSV | `POST /data-sources/{id}/uploads` bounded multipart CSV creates import job; `GET /jobs/{id}` exposes sanitized diagnostics; stage, validate, atomically publish metadata |
| Schema | `GET /data-sources/{id}/schemas`, `/tables`, `/metadata` accept schema version and bounded filters; filter catalog objects by caller grants |
| Analytics | `POST /analytics/query` `{conversation_id?,source_id,question,output_preferences?}` -> `{id,status,events_url}`; no tenant ID, caller SQL, provider secrets or authorization flags |
| Query details | `GET /analytics/query/{id}` returns status, plan, assumptions, completeness, latency; `GET /{id}/sql` returns authorized redacted template/report; `GET /{id}/results` returns typed columns, bounded rows, completeness and next cursor |
| Control | `POST /analytics/query/{id}/cancel` idempotent cancel request; `POST /{id}/approval` `{artifact_digest,decision,reason,revision}` admin review; cannot override prohibited SQL |
| Progress | `GET /analytics/query/{id}/events` authenticated SSE with persisted cursor, `Last-Event-ID`, heartbeat and expiry; no bearer secrets in query strings |
| Conversations | `POST/GET /conversations`, `GET /conversations/{id}`; `POST /{id}/messages` accepts user role text and optional clarification reference, returns the new analysis or message ID; one canonical analysis submission service prevents duplicate paths |
| Semantic catalog | `GET/POST /metrics`, `PATCH /metrics/{id}` create draft versions; `POST /metrics/{id}/versions/{version}/approve` records owner/admin approval; no arbitrary executable formula strings |
| Reports | `POST /reports` snapshots a completed/partial analysis; `GET /reports/{id}`; `PUT /reports/{id}/grants/{membership_id}` explicit sharing; `POST /analytics/query/{id}/exports` creates authorized CSV or HTML report export job |
| API keys | `POST/GET /api-keys`, `DELETE /api-keys/{id}`; secret returned once; scoped to organization and intersection of active creator permissions |
| Evaluations | `POST /evaluations/run` admin-only versioned config/fixture reference -> run ID; `GET /evaluations`, `GET /evaluations/{id}/results` with measured counts, failures and immutable manifest |
| Administration | `GET /audit-logs` admin-only filtered cursor list; usage summary `GET /organizations/usage`; settings PATCH with revision and auditing |

Business metric CRUD is distinct from Prometheus exposition at internal
`/internal/metrics`, outside `/api/v1`. `/health/live` checks process viability;
`/health/ready` checks control database and required broker/config readiness,
not every customer's database or LLM provider. Protect OpenAPI and operational
endpoints according to deployment policy. OpenAPI generation, compatibility
checks and a generated frontend client are Phase 1+ work, not artifacts claimed
in this phase.

## 7. Catalog, connectors and execution

`DatabaseConnector` defines typed `connect`, `disconnect`, `test_connection`,
`get_schemas`, `get_tables`, `get_columns`, `get_relationships`, `get_indexes`,
`explain_query`, `execute_query` and `cancel_query` capabilities. Context-managed
resources close in `finally`; driver errors become classified typed failures.
PostgreSQL and MySQL have dialect-specific policy/timeout tests. Managed CSV
becomes generated PostgreSQL tables, not a third arbitrary SQL runtime.

Discovery reads metadata through a dedicated least-privilege introspection path;
analytical SQL cannot reuse that path for catalog access. Publish a new immutable
snapshot only after a complete sync. Preserve the last successful snapshot on
failure, mark it stale, and require refresh on incompatible source-schema drift.

Schema retrieval first intersects catalog objects with current authorization.
Rank lexical matches, curated synonyms/descriptions and approved metrics; expand
through verified FK paths with bounded graph depth. Inferred relationships remain
candidates until an administrator verifies keys/cardinality. Embeddings are
optional and tenant/version scoped; they never override authorization or create
valid joins by name similarity. Return selected objects and selection reasons
under a token budget, reserving room for plan and output. Do not fetch raw values
by default just to improve retrieval.

Pool source connections by `(organization, source, credential_version, role)`,
with bounded per-source and global pool counts, short acquisition deadlines,
idle eviction and rotation invalidation. Do not create pools for unbounded tenant
cardinality. PostgreSQL control-plane pooling is separate.

Initial **proposed defaults**, to be tuned by tests, not measured performance:
10-second connection timeout, 30-second source statement timeout, 120-second
analysis deadline, 1,000-row/5-MiB result cap, 100-row page, two SQL repair attempts,
eight executed analysis steps, one active execution per source/member and four per
organization, 10-MiB CSV upload cap. Enforce per-cell limits and stop streaming at
the byte cap; LIMIT alone does not bound scanned work. Administrative policy may
tighten these values; hard ceilings prevent an approval from making them unlimited.
Model token/cost budgets and source cost thresholds are dialect-specific settings;
missing/unknown estimates require review or rejection, never an assumed zero cost.

Plain `EXPLAIN` is permitted only after AST validation; never `EXPLAIN ANALYZE`.
Cost admission must be tested per dialect because optimizer estimates differ.
Timeout, remote cancellation and stale lease fencing are independent safeguards.
At-least-once queue delivery cannot guarantee exactly-once source execution:
persist attempts, hold an execution lease, and reconcile an uncertain remote query
before allowing another attempt. Do not automatically replay dispatched SQL.

## 8. Product and evidence experience

The analyst workspace shows plan, assumptions, live stage, cancel control,
SQL/report, result completeness, table/chart, cited conclusions and measured
latency. Clarification and review are first-class states rather than generic
errors. Navigation also includes auth/onboarding, overview, sources/catalog,
history, evaluations and administration. Every enabled action must have a real
API and explicit loading/empty/error/permission state; unimplemented actions are
absent or labeled unavailable, never decorative buttons.

Chart selection is deterministic from approved result metadata: time series to
line/area, categories to vertical/horizontal bar, two numeric fields to scatter,
one aggregate to KPI, records to table. Pie requires a meaningful nonnegative
part-to-whole with bounded categories, not just numeric values. Recharts receives
data-bound specifications, never executable model-supplied JavaScript. Users can
switch only to compatible chart types. Decimal values remain exact for metrics;
plotting conversions must not change displayed evidence values.

CSV exports use result authorization/retention and formula-injection protection.
Report export initially means safe downloadable HTML with provenance, not a
mandatory PDF service. Reopening an analysis displays its historical versions and
result freshness; rerunning is a new authorization-checked job.

## 9. Reliability and observability

Persist query transitions, outbox events and append-only execution events.
Correlation ID follows HTTP -> outbox -> Celery -> graph -> runner and provider
calls. OTel traces timing and identifiers, not prompts, SQL bindings or result
rows. Structured logs contain safe error codes and resource IDs. Metric labels
must have bounded cardinality; tenant/query IDs belong in controlled traces, not
Prometheus labels.

Measure request/error counts, stage/provider/source latency, token usage, actual
provider-reported usage or clearly marked estimates, cancellation, queue age,
deadline expiry, outbox lag and evaluation failures. Histograms support P50/P95;
no numbers are reported until real runs exist. Price manifests are versioned;
unknown token usage/prices produce unknown cost, not zero.

Retry idempotent metadata/provider requests only within a deadline with capped
exponential backoff and jitter; handle provider throttling explicitly. Circuit
breakers are source/provider scoped and emit actionable errors. Shutdown stops
new leases, drains bounded work and cancels/reconciles active remote queries.
Broker/cache failure must not discard committed jobs or bypass rate limits.
Backups require encrypted storage and tested restore; retention applies to
results, conversation content and exports as well as primary records.

## 10. Evaluation design

Create at least 100 versioned realistic cases against the deterministic commerce
fixture before claiming analytics readiness. Cover the ten requested scenarios,
follow-ups, empty/partial data, ambiguous metrics/timezones, join fan-out, refunds,
SQL attacks, prompt injection, disallowed columns, cross-tenant artifacts,
cancellation and provider failures. Each case records intent, expected table and
column sets, typed reference result/calculation, clarification behavior, safety
outcome, comparison tolerance and fixed clock.

Use sorted/multiset comparisons for unordered results, decimal-exact money,
explicit numeric tolerances where justified, and independent reference
calculations (not regenerated model SQL). Compare results, not only SQL strings.
Classify invalid SQL, wrong joins, wrong periods, unauthorized attempts and
unsupported claims separately. Use held-out cases to avoid prompt overfitting.

Report SQL execution/result correctness, semantic intent, unsafe rejection,
schema Recall@K/table precision/column recall, factual correctness, evidence
coverage/citation validity/unsupported claims, end-to-end and stage latency,
token usage and cost per successful query. Specify denominators: for example,
execution success excludes cases correctly requiring clarification; unsafe
rejection covers the attack subset; latency includes failures and separately
reports successful runs. Record sample counts, distributions and uncertainty.
Any supplemental LLM judge is labeled and separate from deterministic scores.

Run manifests pin source snapshot, dataset/reference hashes, seed, clock, prompt,
model/provider version, decoding settings, policy/parser version and code commit.
Compare configurations on identical cases with repeated runs when nondeterminism
matters. External-provider evaluation is opt-in and quota-limited.
**There are no benchmark results yet.** The evaluation dashboard must distinguish
"not run", "unavailable" and zero.

## 11. Prioritized roadmap and approval gates

| Priority / phase | Increment and verification gate |
|---|---|
| P0 / Phase 0 | Approved: boundaries, scope, defaults, semantics and ADRs; retain this decision record |
| P0 / Phase 1 | Minimal React shell + FastAPI, validated settings/redaction, PostgreSQL/Alembic, Redis/Celery/outbox skeleton, Docker/Nginx, health/readiness, structured logs, CI; clean checkout boots with documented commands, migration runs, API/worker smoke tests and frontend type/build checks pass |
| P0 / Phase 2 | Registration/login, rotating sessions, org membership/RBAC, RLS and composite FKs, audit, rate limits; adversarial cross-tenant tests including worker/pool reuse and denied exports |
| P0 / Phase 3 | PostgreSQL then MySQL connectors, encrypted credentials/rotation, network controls, atomic catalog sync, bounded CSV import; integration tests on real engines, rotation and malformed-file tests |
| P0 / Phase 4 | Retrieval, approved semantic catalog, typed plan/SQL, AST gate, execution artifacts, read-only runner, cost gates, cancellation/history; malicious SQL and actual DB permissions/timeouts proven before natural-language execution is enabled |
| P1 / Phase 5 | Controlled LangGraph, clarification/resume, limited repair, evidence calculations/claims and follow-ups; deterministic fake-provider transition tests plus explicitly labeled live-provider tests |
| P1 / Phase 6 | Full analyst/source UX first, then dashboard/history/admin/evaluations/report sharing; Playwright tests exercise real backend actions and permission/error states |
| P1 / Phase 7 | >=100 reference-backed cases, configuration comparisons, observability and usage reports; reproducible measured report with visible failures, not an invented target score |
| P0 release gate / Phase 8 | Threat-model tests, load/cancellation/restore/failure tests, deployment/secrets/network docs, dependency scans, final README and recorded demo; publish limitations and observed measurements |

**First implementation milestone is Phase 1 only**: a runnable, observable
foundation with no customer-source query access. Authentication and source
execution remain disabled/unavailable until their security gates are satisfied.
Frontend work starts as a shell in Phase 1; complete pages wait for real APIs.
Each milestone updates the tracker with changed files and exact executed checks.
Do not equate scaffolding, passing unit tests or a green CI badge with production
readiness.

## 12. Major risks and mitigations

| Risk | Mitigation / evidence required |
|---|---|
| SQLGlot parsing differs from the engine; side-effecting SELECT/functions | Dialect-qualified AST/function allowlists, reject unknowns, real-engine malicious corpus, database grants and read-only transactions; parser is not the sole boundary |
| Tenant or column leakage via queries, caches, exports or resumptions | Composite ownership, FORCE RLS, lineage-aware column checks, policy-bound artifacts, reauthorization, adversarial integration tests |
| Shared-source row isolation cannot be guaranteed by guessed predicates | Initial sources require externally enforced tenant-isolated roles/views/RLS; unsupported arbitrary mixed-tenant tables are rejected |
| SSRF or database protocol access into internal infrastructure | Approved endpoints, DNS/IP/egress enforcement at connect time, no driver escape options, production network policy |
| Join fan-out, unclear revenue semantics and spurious causal narratives | Approved metric grain and ledger rules, deterministic reference calculations, verified joins, contribution analysis labeled noncausal |
| LLM data exfiltration or hallucinated facts | Minimal redacted context, per-source egress policy, opaque untrusted data, no credentials/tools, claim ledger and numeric validation |
| At-least-once tasks rerun expensive queries; cancel races | Transactional outbox, leases/fencing, remote handles, state CAS, no automatic uncertain execution replay |
| Query cost/timeout behavior differs across MySQL/PostgreSQL | Separate engine tests and admission policies, server hard timeouts/kill channel, unsupported capabilities fail closed |
| Many pools or large results exhaust resources | Pool LRU/global caps, bounded pages/cells/bytes, quotas, TTL, measured load and backpressure |
| Schema/permission drift invalidates stored plans | Version pinning and pre-execution recheck; stale approval invalidation, new validation on repair |
| Security posture outpaces portfolio deployment resources | Default deny unsupported features; isolate demo from real data; document residual gaps instead of calling Compose production-secure |
| Scope creates superficial breadth | Phase gates and working vertical slices; no fake screens, fabricated evaluation results or premature microservices |

## 13. Decisions for approval

All planned phases and proposal defaults are approved. The design keeps the specified stack.
The significant choices are OIDC-ready local session authentication initially,
externally enforced source row isolation, CSV materialization in managed
PostgreSQL, bounded control-database result storage, and explicit approval of the
demo's payment-ledger business definitions.

Production hosting/cloud, identity provider/SSO, KMS/secret manager, allowed source
network ranges, retention/data residency, LLM egress policy and license remain
deployment decisions. They do not block a synthetic local foundation; they do
block claims of production readiness or real customer-data onboarding. Approval
of this design is not approval to send real data to any external model.
