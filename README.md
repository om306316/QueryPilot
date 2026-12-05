# QueryPilot

Evidence-backed analytics / a runnable synthetic-data portfolio showcase.

QueryPilot is being built as a modular enterprise analytics product: understand a
question, retrieve authorized schema and approved business definitions, plan an
analysis, independently validate SQL, execute within strict database limits, then
present only conclusions grounded in actual results.

**Current scope: resume/showcase MVP, not production readiness.**
The analyst demo connects supported natural-language questions to actual read-only
SQLite SELECTs over reproducible synthetic commerce, charts, SQL/bindings, result
tables and Markdown/CSV exports. Its planner selects curated recipes; it is
**not general-purpose LLM Text-to-SQL**. No customer database, model API or paid
resource is connected. Existing PostgreSQL/authentication/source foundations are
preserved separately; their live analytical execution remains disabled.

## Run the showcase without Docker, PostgreSQL or API keys

Requires Python 3.12+, [uv](https://docs.astral.sh/uv/) and Node 22+.
From the repository root, install the locked Python dependencies, then start the
synthetic-only backend on loopback:

```powershell
uv sync --frozen --group dev
uv run --no-sync uvicorn backend.app.showcase:app --host 127.0.0.1 --port 8000
```

In a second terminal:

```powershell
Set-Location frontend
npm ci --no-fund --no-audit
npm run dev
```

Open `http://127.0.0.1:5173`. Ask **“Why did captured revenue decline last month?”**
or choose one of the six suggested questions. The API executes SQL: February
captured revenue is $10,000 and March is $8,500, a 15% decline concentrated in the
synthetic Latin America region. Net revenue differs because refunds are recognized
by payment date. Inspect the chart, executed rows and SQL, then export the report
or exact-cent CSV.

The demo clock is fixed at **1 April 2026 UTC**, not today's date. Monthly trends
span January 2025 through March 2026. It supports captured/net revenue comparison,
trends and regional breakdown, refunds, customer counts and product units. Other
phrasing, custom filters/dates/SQL, forecasts and private details return clarification
instead of a guessed answer. Recent questions live only in the current browser
session. Contributions are synthetic decompositions, not causal explanations.

The standalone entrypoint exposes only `/api/v1/demo/catalog`,
`/api/v1/demo/analyze` and API docs. It does not expose account/admin/source APIs
or pretend PostgreSQL/Redis readiness. SQLite is **demo-only**, with parameterized
curated SELECTs, SQLGlot structural checks, read-only execution and bounded output;
the original platform still uses PostgreSQL. No source database is auto-seeded.

For the full Docker Compose platform, set `QUERYPILOT_SHOWCASE_ENABLED=true` in
your development `.env` before starting. It is otherwise off and rejected in
production. `/engineering` retains the foundation overview; account/source
screens still require their separately configured development services. Keep all
application ports private/loopback.

## What works in the foundation

- Typed FastAPI platform and live/readiness endpoints with OpenAPI.
- Validated environment settings, safe error envelopes and correlation IDs.
- Structured metadata-only application logs; secret settings are masked.
- Internal transactional outbox and idempotent smoke-job completion.
- Alembic migrations for internal jobs/outbox and tenant/authentication state.
- React engineering overview with actual API/readiness requests, refresh, responsive layout
  and light/dark theme. It does not display simulated analytics.
- Dependency lockfiles, generated TypeScript API types, local Compose assets
  and GitHub Actions checks. The [actual acceptance run](https://github.com/om306316/QueryPilot/actions/runs/47327908856)
  passed real PostgreSQL migrations, Redis/Celery delivery and full Compose boot.
- A first Phase 2 increment adds tenant-owned organization/membership/audit models,
  server-only access primitives, composite ownership and forced PostgreSQL RLS.
  Its [acceptance run](https://github.com/om306316/QueryPilot/actions/runs/47330006091)
  passed all 30 backend tests, including non-owner RLS/pool-reuse cases.
- Internal Argon2id password primitives and opaque access/refresh session storage
  with rotation, replay revocation, expiry and live membership checks passed
  [session acceptance](https://github.com/om306316/QueryPilot/actions/runs/47331194003).
  A subsequent [development-only authentication API](docs/deployment/local-auth.md)
  adds credential-backed registration/login/me/refresh/logout, Origin/CSRF checks,
  Redis throttling and a non-owner runtime-role startup guard. It is off by default
  and rejected in production. Its
  [database/HTTP gate](https://github.com/om306316/QueryPilot/actions/runs/47334194471)
  passed actual PostgreSQL and Redis checks.
- The `/account` screen connects real registration/login/session/logout APIs,
  using React Hook Form and Zod. Runtime-disabled and service-error states do not
  show a fake signed-in workspace. The
  [actual Chromium Compose gate](https://github.com/om306316/QueryPilot/actions/runs/47336104867)
  passed registration, HttpOnly cookie metadata, renewal, logout and login.
- Transactional authentication audit and scoped organization APIs passed
  [actual PostgreSQL acceptance](https://github.com/om306316/QueryPilot/actions/runs/47338065704).
  The `/organization` page connects bounded admin member/audit previews;
  its [extended browser gate passed](https://github.com/om306316/QueryPilot/actions/runs/47339433247).
  Revision-checked access editing and concurrent last-admin protection also
  [passed PostgreSQL/Chromium acceptance](https://github.com/om306316/QueryPilot/actions/runs/47341620845).
  Invitations remain unavailable.
- Password replacement/global sign-out, scoped API-key lifecycle and connected
  key administration are implemented for the gated development identity adapter.
- The default-off `/sources` screen registers encrypted synthetic credentials,
  replaces/revokes them and manages explicit, revision-fenced source eligibility.
  Sources remain unverified; eligibility is not query-execution approval.
  [Setup and production limitations](docs/deployment/source-credentials.md).
- The default-disabled `/catalog` page reads only stored, explicitly selected
  columns through authenticated metadata delivery. It does not open a source
  connection, execute SQL or call a model. Its
  [activation and grants](docs/architecture/catalog-columns.md#development-metadata-delivery)
  require a metadata-only runtime role and an existing published catalog.
- The default-disabled `/questions` page stores encrypted synthetic input and
  shows only a storage receipt. It does not queue analysis or dispatch a model.
  [Activation and storage limits](docs/architecture/analysis-questions.md#default-disabled-development-submission)
  require an explicit external wrapping key and a write-only question role.
- Independent default-disabled
  [intake registration and observation](docs/architecture/analysis-questions.md#owner-scoped-intake-registration-and-observation)
  adds idempotent owner request receipts and optional stored job metadata.
  It does not enqueue work, expose leases or generate answers; startup rejects
  worker privileges. [Actual acceptance](https://github.com/om306316/QueryPilot/actions/runs/47486446025)
  passed the backend, frontend and connected disposable browser gates.
- Default-disabled `/metrics` reads approved, versioned business definitions
  bound to the current source catalog and selected columns. Administrative drafts
  and exact approvals use the [semantic API](docs/architecture/semantic-metrics.md).
  No formula, source SQL or model context is executed by this metadata reader.
  [Actual semantic catalog acceptance](https://github.com/om306316/QueryPilot/actions/runs/47497797200)
  passed all backend, frontend and connected browser gates.
- Internal hostname-verified, IP-pinned TLS transport,
  [bounded PostgreSQL metadata discovery](docs/architecture/postgres-catalog.md),
  [canonical documents](docs/architecture/catalog-document.md),
  [immutable internal publication](docs/architecture/schema-publication.md),
  [explicit object/column metadata policy](docs/architecture/catalog-columns.md) and a
  [narrow offline SQL admission gate](docs/architecture/sql-admission.md) are
  implemented but not wired into an analytical runner.
  [Latest accepted source/authorization/TLS/catalog run](https://github.com/om306316/QueryPilot/actions/runs/47433046845)
  passed 510 backend/AI tests, 32 frontend tests, migrations, Redis/worker,
  Compose and the connected Chromium flow.
- Exact offline [demo ledger calculations](docs/architecture/demo-ledger.md)
  cover cent allocation, recognition, distinct-order AOV and explicit
  timezone/frozen-clock calendar windows; their
  [acceptance run](https://github.com/om306316/QueryPilot/actions/runs/47419953630)
  passed all 378 backend/AI cases. A separate
  [versioned synthetic commerce fixture](docs/deployment/synthetic-demo.md)
  supports explicit initialization of a fresh, isolated development database;
  it does not enable analytical source execution or model access.
- A disabled-by-default [structured model-provider library](docs/architecture/model-providers.md)
  has provider-neutral contracts and OpenAI/Azure chat-completions adapters with
  bounded strict JSON requests/replies, sanitized failures and cancellation.
  Only synthetic mocked wire checks have run; no live provider, production agent or
  application model egress is enabled.
  Its [actual foundation gate](https://github.com/om306316/QueryPilot/actions/runs/47437067379)
  passed 563 backend/AI cases, 32 frontend cases and the Compose/Chromium flow.
- A bounded internal [LangGraph intake](docs/architecture/intent-intake.md)
  classifies questions, extracts typed candidates and independently checks
  metric revisions, dimensions, currency and frozen calendar periods.
  Clarification/rejection, shared budgets and tracing isolation are tested with
  synthetic fixtures. It has no durable job, runtime endpoint or SQL authority.
  Its [actual integration gate](https://github.com/om306316/QueryPilot/actions/runs/47439859790)
  passed 604 backend/AI cases, 32 frontend cases and Compose/Chromium.
- An offline [EXPLAIN estimate boundary](docs/architecture/explain-estimates.md)
  bounds and validates PostgreSQL plan JSON, checks cost/cardinality/estimated
  row-volume thresholds and requests review or rejects high estimates.
  It does not dispatch SQL or approve execution.
  Its [actual PostgreSQL acceptance](https://github.com/om306316/QueryPilot/actions/runs/47441742266)
  passed 660 backend/AI cases, 32 frontend cases and Compose/Chromium.

See the [implementation tracker](docs/IMPLEMENTATION_STATUS.md) for precise
implemented/partial/not-implemented distinctions and executed checks.

The internal [protected question store](docs/architecture/analysis-questions.md)
adds owner-bound encrypted inputs and atomic audits, not an analytical API.
Its temporary immutable lifetime cap and missing production retention/worker
boundaries are explicit. Its
[actual PostgreSQL acceptance](https://github.com/om306316/QueryPilot/actions/runs/47444358191)
passed 696 backend/AI cases, 32 frontend cases and Compose/Chromium.
Owner-bound idempotent request registration also
[passed actual acceptance](https://github.com/om306316/QueryPilot/actions/runs/47445830800)
with 715 backend/AI cases and 32 frontend cases; it does not enqueue a worker.
The [commit/cancellation follow-up](https://github.com/om306316/QueryPilot/actions/runs/47446953450)
passed 722 backend/AI cases, including real deferred-commit rejection and
cryptographic deadlines, plus all frontend and Compose/Chromium gates.
Internal [durable job control](docs/architecture/analysis-jobs.md) adds
single-attempt leases, revision fencing and cancellation/uncertainty states;
it is not wired to analytical delivery, successful outcomes or external effects.
Its [actual PostgreSQL acceptance](https://github.com/om306316/QueryPilot/actions/runs/47449563394)
passed 761 backend/AI cases, 32 frontend cases and all integration gates.
The independent [model-accounting ledger](docs/architecture/model-accounting.md)
adds immutable budgets and reservations, unknown-usage blocking and append-only
settlement, without authorizing or dispatching a provider request.
Its [actual PostgreSQL acceptance](https://github.com/om306316/QueryPilot/actions/runs/47452414239)
passed 806 backend/AI cases, 32 frontend cases and all integration gates.
An independent [encrypted intake checkpoint store](docs/architecture/intake-checkpoints.md)
persists owner/lease-bound stage outcomes and frozen accounting snapshots.
Its [actual acceptance](https://github.com/om306316/QueryPilot/actions/runs/47455163748)
passed 840 backend/AI cases and all integration gates. Checkpoints are not
analytical answers, job completion or worker delivery.
The independent [provider-policy and issued-marker boundary](docs/architecture/model-policy.md)
adds exact owner question-text consent and non-replayable potential-effect records.
Its [actual acceptance](https://github.com/om306316/QueryPilot/actions/runs/47457898479)
passed 890 backend/AI cases and all integration gates. It does not authorize
source metadata or connect a provider client.
An internal [protected key and question-only classification boundary](docs/architecture/model-credentials.md)
now composes exact-version key resolution with one structured call, durable
accounting and encrypted stage storage. Its [actual acceptance](https://github.com/om306316/QueryPilot/actions/runs/47461099529)
passed 962 backend/AI cases and all integration gates. Its provider factory is injected and tests use HTTP mock
transport. No live provider, API/worker delivery, metric-bearing graph, SQL
execution or analytical answer is enabled.
The [atomic intake-stop boundary](docs/architecture/analysis-jobs.md) now closes
the classifier's authority with its non-candidate checkpoint, without declaring
analytical success. Its [actual acceptance](https://github.com/om306316/QueryPilot/actions/runs/47463212533)
passed 979 backend/AI cases and all integration gates.

## Architecture and technology

The [system design](docs/architecture/system-design.md) contains architecture
and question-to-answer diagrams, target repository layout, entities, API contracts,
trade-offs, risks and the full roadmap. Related references:

- [Controlled agent workflow](docs/architecture/agent-workflow.md)
- [SQL and tenancy security model](docs/architecture/security-model.md)
- [Architectural decisions](docs/decisions/)
- [Current OpenAPI document](docs/api/openapi.json)

The approved stack is React, TypeScript, Vite, Tailwind/shadcn patterns, TanStack
Query, Zustand, FastAPI, Pydantic v2, SQLAlchemy 2, Alembic, PostgreSQL, Redis and
Celery. SQLGlot is used by the narrow offline admission gate; LangGraph is used
only by the internal intake library. Additional UI libraries and runtime connectors will be
introduced when their phases are implemented, not installed merely for a feature
list. OpenTelemetry/Prometheus integration is planned.

The modular backend and AI engine will share typed interfaces, while restricted
workers isolate long-running source execution. PostgreSQL owns durable state;
Redis is not the only copy of a queued job. The current worker handles only
internal deployment smoke jobs, **not analytical queries**.

## Local setup: Docker Compose

Requires Docker Engine/Desktop with Compose v2 and available ports 5432, 6379,
8000 and 8080. Docker is unavailable on the local Windows host; the full boot
procedure was subsequently observed passing in the linked Linux Actions run.

From PowerShell at the repository root:

```powershell
Copy-Item .env.example .env
# Replace the placeholder password in BOTH POSTGRES_PASSWORD and the database URL.
# Use a random URL-safe password, or percent-encode it in the URL.
docker compose config --quiet
docker compose up --build --wait --wait-timeout 240
```

Open `http://localhost:8080`. Development OpenAPI UI is at
`http://localhost:8000/docs`. Readiness at `/health/ready` requires a reachable
broker and migrated control database; process liveness does not.

The `migrate` service must succeed before the API/worker/outbox start. PostgreSQL
and Redis persist in named volumes. `docker compose down` stops containers without
deleting data. Do not remove volumes unless you intend to delete local data.
All published ports bind to loopback. Compose uses a development database owner
role and unauthenticated internal Redis; it is **not a production deployment**.

## Recommended cloud workflow: GitHub Codespaces

The repository includes a [devcontainer](.devcontainer/devcontainer.json) with
Python 3.12, Node 22, pinned uv, PostgreSQL and Redis sidecars. This avoids
installing databases or Docker on your laptop. It is **configuration-ready, not
yet validated by an actual Codespaces creation**.

Select the pushed `om306316-querypilot-phase-zero-design` branch in the repository's
**Code > Codespaces** menu and create a 2-core Codespace. Do not select `main`
until these changes are there. The container's post-create command installs
locked dependencies and runs migrations. No GitHub cloud resource is created
by committing this configuration.

In the Codespace terminal (Linux commands):

```sh
uv run --no-sync uvicorn backend.app.main:create_app --factory --host 0.0.0.0 --port 8000 --no-access-log --no-proxy-headers
```

In a second terminal:

```sh
npm --prefix frontend run dev:cloud
```

Open the forwarded **5173** frontend port. Keep 5173 and 8000 **private** in the
Ports panel; no login system exists yet. The frontend calls the API through Vite's
same-origin proxy, so do not enable wildcard CORS or public port visibility.
Database and Redis ports are deliberately not published or forwarded.

To clear the current integration gate inside the Codespace:

```sh
uv run --no-sync alembic -c backend/alembic.ini check
uv run --no-sync pytest -q
uv run --no-sync python -m infrastructure.scripts.verify_worker
```

The devcontainer provides an isolated development test database, so its
PostgreSQL test is enabled. `verify_worker` starts and stops its own temporary
worker and publishes its own smoke job; no separate worker/relay is needed for
that command. To leave a worker and relay running for development, use the worker
commands in the local-development section with `--pool=solo`.

Use the smallest suitable Codespace, stop it when idle, and delete unused
Codespaces/storage deliberately through GitHub. Quotas, billing, auto-stop and
organization policies vary; this setup is not a promise of free hosting. Avoid
paid always-on deployment until the application is ready. This container is a
development environment, not production isolation.

## Push-time checks: GitHub Actions

[CI](.github/workflows/ci.yml) runs on pushes and pull requests with read-only
repository permissions. Separate jobs cover backend lint/types/tests and real
PostgreSQL/Redis smoke checks; frontend lint/types/tests/build/generated contracts;
dependency audits; and a full Compose build/startup check. Fork/untrusted code
does not receive production secrets.

The [Phase 1 acceptance run](https://github.com/om306316/QueryPilot/actions/runs/47327908856)
passed all three jobs. Its predecessor exposed a real Zod advisory; Zod was
upgraded to patched v4 before the clean rerun. No PR was opened and `main` remains
unchanged. Jobs use standard Ubuntu runners, bounded timeouts, no uploaded
artifacts and no persistent caches.

The repository is private. Included allowance was checked before these runs and
the billing API reported zero net Actions charges afterward; private CI is **not**
unlimited. Recheck allowance before additional runs. Public release remains on
hold for historical commit-identity privacy review. No billing settings were
changed. Advisory outages fail the audit step instead of reporting a clean scan.

Run an internal smoke job and inspect its eventual durable status:

```powershell
docker compose exec backend python -m backend.app.workers.smoke
# Substitute the printed UUID below.
docker compose exec backend python -m backend.app.workers.smoke --status JOB_UUID
```

An outbox relay publishes committed jobs; the worker's completion update is
idempotent. This is not an exactly-once source-execution system. Catastrophic
broker data loss after publish requires future reconciliation controls.

## Local development without containers

Requires Python 3.12+, `uv`, Node 22+ and running PostgreSQL/Redis. On Windows ARM,
use x64 Python 3.12 if native binary driver wheels are unavailable.

```powershell
uv sync --frozen --group dev
npm --prefix frontend ci --no-fund --no-audit
$env:QUERYPILOT_DATABASE_URL = 'postgresql+asyncpg://querypilot:YOUR_PASSWORD@localhost:5432/querypilot'
$env:QUERYPILOT_BROKER_URL = 'redis://localhost:6379/0'
uv run --no-sync alembic -c backend\alembic.ini upgrade head
uv run --no-sync uvicorn backend.app.main:create_app --factory --host 127.0.0.1 --port 8000 --no-access-log --no-proxy-headers
```

In another terminal:

```powershell
npm --prefix frontend run dev
```

Vite proxies `/api` and `/health` to port 8000; no permissive CORS is necessary.
Worker/outbox commands (separate terminals with the same environment):

```powershell
uv run --no-sync celery -A backend.app.workers.celery_app:celery_app worker --pool=solo --queues=system --loglevel=WARNING
uv run --no-sync python -m backend.app.workers.outbox
```

The lockfiles were resolved through the environment's anonymous Microsoft
package proxy. Where `files.pythonhosted.org` fails TLS, the working configured
equivalent for build dependencies was:

```powershell
$env:UV_DEFAULT_INDEX = 'https://packagefeedproxy.microsoft.io/pypi/simple/'
```

Do not disable TLS validation. Docker runtime requirements are exported as
hash-pinned package names rather than private credential-bearing URLs. Network
access to the selected package sources is still necessary.

## Environment variables

| Variable | Requirement |
|---|---|
| `POSTGRES_PASSWORD` | Local Compose database password; no committed real value |
| `QUERYPILOT_DATABASE_URL` | Required `postgresql+asyncpg` URL; treated as a secret |
| `QUERYPILOT_BROKER_URL` | Required `redis`/`rediss` URL; treated as a secret |
| `QUERYPILOT_ENVIRONMENT` | `development`, `test` or `production`; default development |
| `QUERYPILOT_LOG_LEVEL` | `DEBUG/INFO/WARNING/ERROR`; production DEBUG rejected |
| `QUERYPILOT_CORS_ORIGINS` | JSON array of exact origins; default empty; HTTPS in production |
| `QUERYPILOT_DEPENDENCY_TIMEOUT_SECONDS` | Dependency check timeout, greater than 0 and at most 10; default 3 |
| `QUERYPILOT_TEST_DATABASE_URL` | Optional disposable migrated PostgreSQL DB for integration tests |

No source credentials, encryption keys or LLM API keys are needed for default
foundation startup. Optional synthetic source registration requires the explicit
key, endpoint allowlist and restricted grants in
[source setup](docs/deployment/source-credentials.md). `.env` is
ignored by git and excluded from Docker build context. Never use real credentials
or customer data in foundation smoke checks.

## Validation and API regeneration

```powershell
uv run --no-sync ruff check backend ai_engine infrastructure\scripts
uv run --no-sync ruff format --check backend ai_engine infrastructure\scripts
uv run --no-sync mypy
uv run --no-sync pytest -q
npm --prefix frontend run typecheck
npm --prefix frontend run lint
npm --prefix frontend test
npm --prefix frontend run build
uv run --no-sync python -m infrastructure.scripts.export_openapi
npm --prefix frontend run generate:api
```

With migrated disposable PostgreSQL and Redis, run:

```powershell
uv run --no-sync alembic -c backend\alembic.ini check
uv run --no-sync python -m infrastructure.scripts.verify_worker
```

SQLite unit tests exercise outbox transaction/idempotency logic only; they do not
prove PostgreSQL locks, RLS or real broker delivery. The optional PostgreSQL test
is explicitly skipped without its test URL. CI defines actual PostgreSQL/Redis
and Compose checks; configuration is not evidence that CI ran successfully.

## Evaluation, demo and limitations

There are **no benchmark results or performance claims**. The future evaluation
framework will compare >=100 versioned questions with independent reference
calculations against a seeded commerce database. Metrics include result
correctness, unsafe SQL rejection, retrieval quality, grounded claims,
latency/usage and cost. An LLM judge will not be the sole oracle.

No demo screenshots or recorded analytics exist yet. The overview intentionally
reports unavailable dependencies and disables source execution. Future phases
cover auth/tenancy, connectors/catalog, SQL governance, controlled agents,
full analyst UX, evaluation and production hardening. The
[security model](docs/architecture/security-model.md) is a design, not an audit
certificate. Verified development authentication/RBAC, encrypted source storage
and narrow SQL/network admission do not establish production readiness.
Source-enforced row isolation, production KMS/IAM separation and the full
source-backed analytical authorization/execution pipeline remain unimplemented.

See [contributing](CONTRIBUTING.md) and
[deployment limitations](docs/deployment/foundation.md). A project license has
not yet been selected; no license grant is implied.