# ADR 0001: Modular monolith, typed contracts and durable workers

Status: **Proposed; awaiting Phase 0 approval.**

## Context

QueryPilot must combine authentication, source management, a controlled AI graph,
long-running queries and a polished client without creating an operationally
expensive microservice portfolio. The repository currently has no implementation.
The [system design](../architecture/system-design.md) defines the complete scope.

## Decision

Keep the requested stack without a mandatory deviation:

- React/TypeScript/Vite, Tailwind/shadcn/ui, React Router, TanStack Query, Zustand,
  React Hook Form/Zod and Recharts.
- Python 3.12+, FastAPI/Pydantic v2, SQLAlchemy 2/Alembic and PostgreSQL.
- Redis/Celery for scheduling and bounded background work, LangGraph for typed
  analytical transitions, SQLGlot for dialect-aware SQL parsing.
- Docker Compose/Nginx for local delivery, GitHub Actions for CI, OpenTelemetry
  and Prometheus-compatible metrics. Pytest/HTTPX/Testcontainers,
  Vitest/RTL/Playwright provide layered testing.

Use one Python workspace with `backend` and `ai_engine` import boundaries.
FastAPI routes call services and never contain business logic. Generate
TypeScript API contracts from OpenAPI; validate runtime payloads independently.
Use lockfiles and select/pin supported dependency versions during Phase 1 rather
than asserting untested version compatibility now.

API, graph worker and restricted source runner are separate processes deploying
shared modules. They are not independent domain microservices. Only the source
runner gets source-network and decrypt capabilities. Synchronous source drivers
run in isolated worker processes; the API does not wait on a long blocking driver.

Use PostgreSQL transactions plus an outbox to persist work before publishing.
Celery is at-least-once delivery; persist leases, attempt IDs and fencing tokens.
LangGraph checkpoints do not confer exactly-once external effects. PostgreSQL,
not Redis, is authoritative for conversations, graph state and query status.

## Alternatives

| Alternative | Why not initially |
|---|---|
| Independent microservice per feature | Distributed contracts and operations outpace this product's scale; module boundaries suffice |
| FastAPI in-process background tasks | Work is lost on restart and competes with request serving |
| Pure async Python tasks for all connectors | Driver cancellation/server timeouts differ; an async function does not guarantee remote cancellation |
| Kafka/Temporal as required infrastructure | Useful at a different durability/workflow scale, but adds deployment complexity before measured need |
| LangGraph as the queue itself | Graph transitions and durable job scheduling are different responsibilities |
| Mandatory pgvector retrieval | Schema selection needs an evaluated lexical/relationship baseline first |
| Single generic frontend state store | Duplicates server caches and encourages stale permission-sensitive data |

## Consequences

The team can deliver vertical slices with fewer deployables while preserving
explicit interfaces. Worker identity/network separation adds real deployment
work; a queue name alone does not isolate privileges. Outbox reconciliation,
stale lease fencing and typed API generation need tests. Runtime and migration
roles remain distinct even locally.

Optional pgvector, provider SDK adapters, KMS and object-storage integrations may
be added for measured needs without changing business interfaces. Additional
production services require approval and a documented operational justification.

## Validation and revisit trigger

Phase 1 must boot from documented commands, execute migrations, persist and claim
a smoke-test job, survive broker interruption without losing the committed job,
and pass API/frontend checks. Revisit service extraction only after measured
scaling, trust or ownership requirements justify it. No such measurements exist.
