# QueryPilot implementation status

Updated: 2026-12-04

## Status policy

All planned phases and Phase 0 defaults were approved on 2026-12-04.
**Phase 1 is partially implemented and locally unit-verified; its full integration
acceptance gate is blocked.** Phase 2 onward has not started. There are no benchmark
runs, customer data or production measurements. The README now documents actual
foundation setup and limitations.

Per feature, record actual changed files, tests added, exact checks executed,
known issues and next action as implementation proceeds. A feature becomes
Implemented only when its required outcome is persistent and verified; distinguish
Partially implemented and Mocked explicitly if either applies. A fake provider in
tests never counts as a working live provider.

## Phase 0 documentation record

| Deliverable | Files changed | Tests added | Checks executed | Known issues / next step |
|---|---|---|---|---|
| Architecture and contract proposal | [System design](architecture/system-design.md) | None; documentation only | Repository contents inspected; documentation checks recorded below | Approved for all phases; verify incrementally |
| Agent/state/conditional paths | [Agent workflow](architecture/agent-workflow.md) | None | Documentation checks recorded below | Contracts remain proposals |
| Threat/SQL/tenancy boundaries | [Security model](architecture/security-model.md) | None | Documentation checks recorded below | Controls not implemented or independently audited |
| Decision records | [Runtime](decisions/0001-modular-monolith-and-runtime.md), [SQL/isolation](decisions/0002-sql-and-source-isolation.md), [Evidence/evaluation](decisions/0003-evidence-catalog-and-evaluation.md) | None | Documentation checks recorded below | Accepted; controls still require implementation |
| Feature tracker | This file | None | Documentation checks recorded below | Update on every implementation milestone |

Phase 0 documentation checks executed: PowerShell recursively checked all seven Markdown
files for existing local link targets, balanced code fences and ASCII content;
all passed. The README had no diff at that point. Mermaid source was reviewed
structurally, not rendered. Current implementation evidence follows.

## Phase 1 increment: actual evidence and blockers

| Area | Actual files | Tests added / executed | Result and known limitations |
|---|---|---|---|
| Workspace/config | [Python manifest](../pyproject.toml), [Python lock](../uv.lock), [frontend manifest](../frontend/package.json), [frontend lock](../frontend/package-lock.json), [.env template](../.env.example) | Backend settings tests; Python dependency audit | Supported x64 Python 3.12 environment installed; native ARM driver wheels unavailable. Audit initially found vulnerable pytest 8.4.2; upgraded to 9.2.0 and repeated audit found no known vulnerabilities |
| API/contracts | [Application](../backend/app/main.py), [contracts](../backend/app/schemas/common.py), [platform route](../backend/app/api/v1/platform.py), [OpenAPI](api/openapi.json), [generated TS](../frontend/src/services/api.generated.ts) | [Foundation tests](../backend/tests/test_foundation.py) | Typed platform/live/readiness endpoints only; no auth or analytics endpoints |
| Logs/health | [Logging](../backend/app/observability/logging.py), [request context](../backend/app/middleware/request_context.py), [health service](../backend/app/services/health.py) | [Health regressions](../backend/tests/test_health.py), log/input/correlation tests | Live smoke exposed raw asyncpg auth exception returning 500; fixed to sanitized 503 and added regressions. Temporary service verified live/proxied responses |
| Persistence/worker | [Models](../backend/app/models/system.py), [migration](../backend/migrations/versions/0001_system_jobs.py), [job service](../backend/app/services/system_jobs.py), [outbox](../backend/app/workers/outbox.py), [task](../backend/app/workers/tasks.py), [worker smoke](../infrastructure/scripts/verify_worker.py) | [SQLite logic tests](../backend/tests/test_outbox.py) pass; [PostgreSQL test](../backend/tests/test_postgres.py) skipped without authorized disposable DB | No real migration, locking or Redis/Celery delivery result observed; internal idempotent smoke jobs only, not analytical execution. Broker catastrophic-loss reconciliation outstanding |
| Frontend | [Overview](../frontend/src/App.tsx), [API service](../frontend/src/services/platform.ts), [theme](../frontend/src/styles.css), [button](../frontend/src/components/ui/button.tsx), [preferences](../frontend/src/stores/preferences.ts) | [UI tests](../frontend/tests/App.test.tsx) and [CSP test](../frontend/tests/security.test.ts) | 4 tests pass, tsc/ESLint/build pass; live HTTP and API proxy work. No browser visual/a11y audit or Playwright suite yet |
| Deployment/CI | [Compose](../docker-compose.yml), [Docker assets](../infrastructure/docker/), [workflow](../.github/workflows/ci.yml), [deployment limits](deployment/foundation.md) | YAML structure parsed; container/service CI authored but not executed here | Docker unavailable. No claim that images build, Compose boots, PostgreSQL migrations execute or remote CI passes |

Executed checks for this increment:

- `uv run --no-sync ruff check backend ai_engine infrastructure\scripts`
  and formatting check: passed.
- `uv run --no-sync mypy`: passed with strict checking of application modules.
- `uv run --no-sync pytest -q`: **16 passed, 1 skipped**;
  PostgreSQL integration test is explicitly skipped, not passed.
- Frontend typecheck, lint, Vitest and production build: passed; 4 tests.
- `pip-audit --skip-editable`: no known vulnerabilities after the pytest update;
  the local editable product itself is not a published dependency advisory target.
- npm production dependency audit: **blocked** by the configured package proxy's
  HTTP 429 advisory endpoint; no clean frontend audit result claimed.
- Live temporary API + Vite smoke: HTML 200, genuine proxied platform/liveness,
  source execution disabled, dependency readiness 503. Services stopped afterward.
- Python/TypeScript API generation and hash-pinned Docker requirements export
  executed. Docker commands and real broker worker smoke are not executed.

Initial direct PyPI CDN TLS failures were resolved with the environment's working
enterprise package mirror and x64 Python. This is no longer a backend unit-test
blocker. A PostgreSQL listener rejected the synthetic smoke credentials; it was
not treated as an authorized test database and no schema changes were attempted.
Needed to clear the integration gate: a Docker-capable environment or authorized
disposable PostgreSQL/Redis services, then execute migrations, real outbox/worker
smoke, integration tests and Compose startup checks. Do not stack tenancy/security
claims on an unverified persistence foundation.

## Codespaces and push-time CI increment

The user selected a reliable low-cost development workflow. Added
[devcontainer JSON](../.devcontainer/devcontainer.json),
[development Compose](../.devcontainer/docker-compose.yml),
[development image](../.devcontainer/Dockerfile) and
[post-create setup](../.devcontainer/setup.sh). The workspace uses Python 3.12,
Node 22 and pinned uv; PostgreSQL and Redis have health checks and no published
database/broker ports. The synthetic development password is not a production
credential. Frontend/API forwarding must remain private.

The [README](../README.md) includes branch selection, post-create behavior,
API/frontend startup, actual integration verification commands, cost/auto-stop
guidance and explicit cloud-run limitations. The existing
[push/PR workflow](../.github/workflows/ci.yml) now also validates the development
Compose configuration. [Deployment limits](deployment/foundation.md) explain why
this is not production hosting.

Executed: parsed devcontainer JSON and both Compose/workflow YAML documents;
checked workspace service/dependency references, expected forwarded app ports,
absence of published database/broker ports and local Markdown links. Repeated
frontend typecheck, lint and all 4 tests passed. No Codespace was created, no
Actions workflow was run, no container was built and no branch was pushed.
Configuration checks do not clear the Phase 1 integration acceptance gate.

## Feature tracker

For rows marked **Not implemented**: **Files changed: none for the feature; tests added:
none; tests executed: none.** Their next-action column names planned acceptance
work, not completed tests. Implementation has not begun for those rows;
additional blocking dependencies are called out where material.

| Phase | Feature | Status | Known issue / next action |
|---|---|---|---|
| 1 | Python/frontend workspace and lockfiles | Implemented | Dependency installs and local checks observed; container reproducibility gate remains separate |
| 1 | FastAPI application and typed OpenAPI contracts | Implemented | Foundation endpoints only; generated contracts, unit and live HTTP checks |
| 1 | React shell, routing, themes and accessibility | Partially implemented | Shell/type/build and 4 tests pass; visual/accessibility/browser acceptance remains |
| 1 | Validated environment configuration/redaction | Implemented | Required secret URLs, exact CORS and safe response/log regression tests |
| 1 | PostgreSQL, SQLAlchemy and Alembic | Partially implemented | Models/migration authored; real migrated database checks blocked |
| 1 | Redis, Celery, outbox and worker smoke path | Partially implemented | SQLite transactional/idempotency logic verified; real broker delivery unverified |
| 1 | Docker Compose, Dockerfiles and Nginx | Partially implemented | YAML/CSP checks pass; no available Docker engine for boot/build |
| 1 | Structured logs, correlation and health/readiness | Implemented | Typed API tests and live dependency-failure 503; worker readiness separate |
| 1 | GitHub Actions lint/test/type/build/scan pipeline | Partially implemented | Workflow authored, not run; npm audit proxy rate-limited locally |
| 1 | Codespaces devcontainer and cloud development workflow | Partially implemented | JSON/Compose references checked; actual Codespace creation/setup and integrations not executed |
| 2 | Registration, login, verification and recovery | Not implemented | Credential hashing, abuse controls and token lifecycle tests |
| 2 | Session rotation, refresh, logout and CSRF | Not implemented | Verify refresh reuse revocation and cross-origin rejection |
| 2 | Organizations, invitations and memberships | Not implemented | Protect last admin; verify invite expiry/ownership |
| 2 | RBAC and explicit source/report grants | Not implemented | Deny ungranted access for every role/path |
| 2 | Tenant RLS, composite FKs and worker isolation | Not implemented | Cross-tenant API/job/cache/checkpoint/pool tests required |
| 2 | API key lifecycle and scopes | Not implemented | Hash secrets, show once, intersect creator permissions |
| 2 | Audit trail, rate limiting, CORS and safe headers | Not implemented | Verify no secrets in logs; expensive actions fail closed on limiter outage |
| 3 | PostgreSQL connector and pooling | Not implemented | Real-engine discovery, read-only and resource cleanup tests |
| 3 | MySQL connector and cancellation capability | Not implemented | Engine-specific timeout/privilege tests required |
| 3 | Credential encryption, rotation and network policy | Not implemented | Production KMS/egress choices remain open |
| 3 | Connection testing and atomic schema discovery | Not implemented | Publish only complete versioned snapshots |
| 3 | Table/column/index/key metadata and relationship graph | Not implemented | Separate inferred candidates from verified joins |
| 3 | Bounded CSV import and isolated managed tables | Not implemented | Validate files, staging cleanup and tenant separation |
| 4 | Approved semantic metric registry and ownership | Not implemented | Demo definitions approved; implement versioned registry |
| 4 | Authorized context selection and schema retrieval | Not implemented | Start lexical/relationship baseline and measure Recall@K |
| 4 | Typed query planning and SQL generation | Not implemented | Must not enable execution before safety gates |
| 4 | SQLGlot AST/lineage/function validation | Not implemented | Malicious dialect tests plus actual DB permission tests |
| 4 | Cost/risk report and artifact-bound approval | Not implemented | Define/test per-dialect estimates and fail-closed unknowns |
| 4 | Read-only execution, caps, pagination and history | Not implemented | Verify rows/bytes/cells/deadlines under failure |
| 4 | Cancellation, leases and uncertain-execution recovery | Not implemented | Never blindly replay a dispatched query |
| 5 | Configurable LLM providers and structured outputs | Not implemented | Real data egress requires source/operator approval |
| 5 | LangGraph nodes, checkpointing and bounded repair | Not implemented | Test every conditional and terminal transition |
| 5 | Clarification, confidence review and unsupported paths | Not implemented | No invented metric definitions or model confidence guarantees |
| 5 | Persistent conversations and analytical follow-ups | Not implemented | Reauthorize on resume; handle concurrent revisions |
| 5 | Result validation and deterministic numerical analysis | Not implemented | Verify grain, nulls, fan-out, refund allocation and truncation |
| 5 | Claim evidence, answer verification and chart specs | Not implemented | Reject unsupported numbers/citations and causal overstatement |
| 6 | Authentication and organization onboarding UI | Not implemented | Connect real APIs and demonstrate denied/error states |
| 6 | Dashboard, usage and recent activity | Not implemented | No synthetic data presented as live usage |
| 6 | Database/schema browser and semantic management | Not implemented | Permission-filter metadata and write-only credentials |
| 6 | Analyst workspace, plan, SQL, results and progress | Not implemented | Real backend E2E including clarification/cancel/approval |
| 6 | Recharts visualizations and data inspection | Not implemented | Compatible types only; actual results and units |
| 6 | CSV/HTML report export and report sharing | Not implemented | Formula-safe exports, authorization and expiry tests |
| 6 | Searchable query/conversation history and reopen | Not implemented | Show historical freshness and pinned versions |
| 6 | Users/roles/permissions/audit/settings UI | Not implemented | Verify admin-only actions and last-admin guard |
| 6 | Evaluation dashboard | Not implemented | Distinguish not run/unavailable from a measured zero |
| 7 | Deterministic e-commerce seed and anomaly manifest | Not implemented | Synthetic only; implement the approved ledger/time semantics |
| 7 | >=100 reference-backed benchmark cases | Not implemented | Include ten requested demos, safety and ambiguity cases |
| 7 | Evaluation runner and prompt/model comparisons | Not implemented | Pin manifests; independent references; no sole LLM judge |
| 7 | Retrieval/SQL/answer quality and cost metrics | Not implemented | Define denominators; preserve unknown measurements |
| 7 | OpenTelemetry, Prometheus and operational views | Not implemented | Trace full lifecycle without sensitive content/high-cardinality labels |
| 8 | Security hardening and adversarial integration suite | Not implemented | Covers source/control-plane boundaries and prompt injection |
| 8 | Load/performance, fault, shutdown and restore tests | Not implemented | Actual measurements and recovery evidence required |
| 8 | Production deployment, secrets and runbooks | Not implemented | Hosting, identity, KMS, residency/retention decisions open |
| 8 | Professional README, contribution guide and license | Not implemented | No screenshots/results exist; owner must choose license |
| 8 | Final demo, limitations and measured evaluation report | Not implemented | Document failures honestly; do not claim readiness without evidence |
| Later | Optional pgvector/embedding retrieval | Not implemented | Add only if evaluated baseline warrants it |
| Later | Forecasting and causal inference | Not implemented | Initially classified as unsupported; separate method/evaluation approval |
| Later | Enterprise SSO/OIDC provider integration | Not implemented | Interface planned; deployment/provider selection pending |

## Immediate next milestone and verification gate

All phases are approved; do not ask for routine repeated approval. Complete
Phase 1 integration acceptance in a suitable authorized environment, then
continue Phase 2 authentication/tenancy. The current blocker is environment
capability, not lack of implementation approval. No external customer-source
execution or production-data model calls are authorized by design approval.
