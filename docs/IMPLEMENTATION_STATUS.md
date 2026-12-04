# QueryPilot implementation status

Updated: 2026-12-04

## Status policy

Phase 0 design documents are authored; **no product feature is implemented**.
All rows below deliberately say **Not implemented**. Proposal text, planned
paths, test ideas and diagrams are not working functionality. There are no
installed application dependencies, migrations, benchmark runs or production
measurements. The original README remains unchanged.

Per feature, record actual changed files, tests added, exact checks executed,
known issues and next action as implementation proceeds. A feature becomes
Implemented only when its required outcome is persistent and verified; distinguish
Partially implemented and Mocked explicitly if either applies. A fake provider in
tests never counts as a working live provider.

## Phase 0 documentation record

| Deliverable | Files changed | Tests added | Checks executed | Known issues / next step |
|---|---|---|---|---|
| Architecture and contract proposal | [System design](architecture/system-design.md) | None; documentation only | Repository contents inspected; documentation checks recorded below | Await user review/approval |
| Agent/state/conditional paths | [Agent workflow](architecture/agent-workflow.md) | None | Documentation checks recorded below | Contracts remain proposals |
| Threat/SQL/tenancy boundaries | [Security model](architecture/security-model.md) | None | Documentation checks recorded below | Controls not implemented or independently audited |
| Decision records | [Runtime](decisions/0001-modular-monolith-and-runtime.md), [SQL/isolation](decisions/0002-sql-and-source-isolation.md), [Evidence/evaluation](decisions/0003-evidence-catalog-and-evaluation.md) | None | Documentation checks recorded below | ADRs proposed, not accepted |
| Feature tracker | This file | None | Documentation checks recorded below | Update on every implementation milestone |

Documentation checks executed: PowerShell recursively checked all seven Markdown
files for existing local link targets, balanced code fences and ASCII content;
all passed. The README has no diff. Mermaid source was reviewed structurally,
not rendered. No application tests can run because there is no application or
test runner configuration. Do not interpret that as a passing application test
result.

## Feature tracker

For every row at this stage: **Files changed: none for the feature; tests added:
none; tests executed: none.** The next-action column names the planned acceptance
work, not completed tests. Known issue for every row is that implementation has
not begun; additional blocking dependencies are called out where material.

| Phase | Feature | Status | Known issue / next action |
|---|---|---|---|
| 1 | Python/frontend workspace and lockfiles | Not implemented | Establish reproducible supported versions and import boundaries |
| 1 | FastAPI application and typed OpenAPI contracts | Not implemented | Add thin routes, consistent errors and contract checks |
| 1 | React shell, routing, themes and accessibility | Not implemented | Typecheck/build shell; no fake feature screens |
| 1 | Validated environment configuration/redaction | Not implemented | Reject missing secrets; verify sensitive values never echo |
| 1 | PostgreSQL, SQLAlchemy and Alembic | Not implemented | Run migration on clean database and test rollback policy |
| 1 | Redis, Celery, outbox and worker smoke path | Not implemented | Verify committed work survives broker unavailability |
| 1 | Docker Compose, Dockerfiles and Nginx | Not implemented | Verify documented fresh-checkout startup and health checks |
| 1 | Structured logs, correlation and health/readiness | Not implemented | Prove safe log shape and dependency failure behavior |
| 1 | GitHub Actions lint/test/type/build/scan pipeline | Not implemented | Add real commands and reproducible caches, no dummy passing jobs |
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
| 4 | Approved semantic metric registry and ownership | Not implemented | User approval needed for proposed demo definitions |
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
| 7 | Deterministic e-commerce seed and anomaly manifest | Not implemented | Synthetic only; approved ledger/time semantics required |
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

## Immediate next milestone and approval gate

Await approval of Phase 0. Only then implement Phase 1's runnable foundation:
frontend shell, API/configuration, control database/migration, Redis/worker/outbox,
local containers, safe logs, health/readiness and real CI checks. No external
customer-source execution or production-data model calls are authorized by
documentation authorship.
