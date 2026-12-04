# QueryPilot security model

Status: **Proposed controls, not implemented or independently audited.**
Related: [system design](system-design.md), [agent workflow](agent-workflow.md),
[execution ADR](../decisions/0002-sql-and-source-isolation.md).

## 1. Assets, adversaries and trust boundaries

Assets include user sessions/API keys, source credentials, catalog details,
business rows, tenant grants, query artifacts, results, exports and audit records.
Treat user questions, database values/comments, metric descriptions, CSV cells,
uploaded filenames, model output and provider errors as untrusted input.

Adversaries include unauthenticated attackers, malicious low-privilege members,
compromised accounts/sources/model output, and accidental privileged misuse.
Database administrators and deployment operators remain privileged actors;
encryption does not protect data from a fully compromised authorized runtime.

| Boundary / threat | Proposed mitigation | Required proof before release |
|---|---|---|
| Browser -> API: stolen session, XSS, CSRF | HttpOnly secure cookies, CSRF token + origin checks, CSP, output escaping, rate limits | Session/CSRF/browser tests, no unsafe model HTML |
| Tenant -> tenant: IDOR, stale grants, cache bleed | Server-derived org, resource ownership, composite FKs, RLS, scoped caches and reauthorization | Multi-tenant API/worker/export/checkpoint tests |
| Model -> runner: prompt/SQL injection | No credentials/tools, independent AST gate, immutable artifacts, database read-only role | Malicious dialect corpus plus real-engine permission tests |
| Connector -> network: SSRF/exfiltration | Endpoint allowlists, DNS/IP checks, TLS validation, egress policy | Loopback/link-local/rebinding/driver-option tests |
| Database -> model/UI: hostile values/comments | Data-only encoding, minimal context, redaction, claim validation, escaped rendering | Stored prompt injection/XSS/CSV formula scenarios |
| Queue -> worker: forged/replayed task | Restricted broker identities, opaque job IDs, DB ownership/leases, artifact digest checks | Duplicate/stale/replayed-job and crash recovery tests |
| Storage -> export/log: sensitive leakage | Protected result TTL, redaction, scoped downloads, encrypted backups | Log capture tests, expiry/revocation/restore drills |
| Upload -> runtime: exhaustion or code execution | Bounded CSV only, staging, generated identifiers, strict parser, no file execution | Huge field/row/encoding, malformed file and cleanup tests |
| Dependencies/ops -> all assets | Lockfiles, pinned images, vulnerability/secret scanning, least privilege | CI scans, provenance, deployment hardening/restore review |

## 2. Authentication and authorization

Initial local authentication uses Argon2id password hashing with benchmarked
parameters, generic login failures, rate limits and email verification/recovery
before public onboarding. An OIDC-ready interface leaves SSO as a later integration,
not a claim of existing enterprise federation.

Use short-lived access sessions and opaque rotating refresh secrets in Secure,
HttpOnly, SameSite cookies; do not store bearer tokens in localStorage. Persist
only hashed high-entropy refresh tokens and token-family lineage. Reuse revokes
the family. Logout, password reset and membership disabling revoke sessions as
appropriate. Cookie-authenticated mutations require anti-CSRF and strict Origin
validation; SameSite alone is insufficient. Support exact-origin CORS only.

The active organization is a server-verified session context selected from active
memberships. An organization/source/resource ID from a client is a selector to
authorize, not a trusted identity assertion. API keys are organization-scoped,
hashed, revocable and expiry-bound; effective permissions are the intersection
of key scopes and the still-active creator's current permissions.

| Role | Authority |
|---|---|
| ADMIN | Manage members, sources, grants, approved metrics and audit; review risk-gated SQL; no override of prohibited SQL or hard resource ceilings |
| ANALYST | Submit analyses against explicitly granted sources/objects, manage own conversations/reports, inspect permitted SQL/results and share where policy allows |
| VIEWER | Read explicitly shared reports and underlying result fields they are authorized to see; no arbitrary analytical execution initially |

Roles are coarse gates, not blanket data grants. Administering a source does not
silently grant permission to disclose sensitive rows to a model. A viewer with
explicit source grants still cannot execute arbitrary queries under the initial
product policy. Avoid implicit "every member sees every analysis".

## 3. Control-plane tenancy

Every tenant-owned table includes organization ownership, including join tables,
checkpoints, outbox, result pages, approvals and audit. Repository methods require
a verified tenant context; no optional tenant argument that falls back to global.
Use composite foreign keys to reject mixed-organization references.

Enable and FORCE RLS on tenant tables. Runtime roles are not table owners,
superusers or `BYPASSRLS`; migrations use a separate administrative role.
Set organization context with transaction-local configuration only after auth.
Missing context denies all tenant data. The context is defense in depth against
missing filters, not a guarantee against total compromise of the trusted API
runtime that establishes it.

Pool checkouts, rollback/error paths, async tasks, exports and administrative
jobs all require isolation tests. Worker messages contain opaque job IDs, not
trusted tenant/principal objects. Workers resolve job ownership through a narrowly
privileged dispatcher and enter scoped transactions; a general worker query
cannot bypass tenant RLS. The dispatch capability is explicit, audited and unable
to read arbitrary business artifacts.

Cache keys include organization, subject/grant revision, source and schema/metric
versions. Do not cache sensitive result content in Redis initially. Every result,
SQL, report, SSE and export download rechecks current grants; prior authorization,
an opaque cursor or an approved query is not permanent access.

## 4. Source-plane row and column boundaries

Control-plane RLS does not protect a customer's external database. Initially
require each source connection to use a dedicated read-only role whose approved
views/RLS/isolated schema already enforce the organization's row boundary.
Distinct organizations cannot share unrestricted source credentials.

Arbitrary shared tables partitioned only by a `tenant_id` column are unsupported
without independently verified database-enforced isolation. Do not claim to solve
this by appending `WHERE tenant_id = ...` to model SQL: subqueries, unions, joins
and views make naive rewriting unsafe. For per-user row policies, use separately
provisioned roles/views with enforced restrictions, or reject that configuration
until a tested row-policy compiler exists. Mark a source's isolation mode during
onboarding and verify it using admin-provided test fixtures.

Authorize all referenced columns, including predicates, joins, grouping,
ordering, CTEs and nested scopes, not just returned columns. Expand stars against
a pinned authorized catalog and validate the resulting projection. Resolve
aliases/scopes with lineage; unknown objects, ambiguous columns, lateral/table
functions, unsupported syntax and unverified views fail closed. Approved views
must have vetted ownership/security behavior; listing a view name is not proof
that its underlying functions or row policy are safe.

Inference through allowed aggregates is a residual privacy risk. Sensitive
sources need curated views, restricted dimensions, minimum-group rules and
possibly differential privacy in a later scope. Do not describe column masking
alone as complete statistical privacy.

## 5. SQL admission pipeline

All source execution, including follow-up investigations, runs through one gate.
The LLM may propose SQL, but cannot select credentials, mutate grants or call a
driver. API routes do not accept arbitrary SQL execution commands initially.

1. Validate payload size, dialect, structured bindings and plan/schema references.
   Never split statements using semicolons or rely on keyword regexes.
2. Parse using a pinned SQLGlot version and explicit dialect. Require exactly one
   complete supported query AST. Comments do not establish safety. Reject parse
   errors, unknown AST nodes and unsupported features.
3. Walk the **entire tree**, including CTE bodies and nested subqueries. Permit
   vetted SELECT/set operations only. Reject DML/DDL, data-modifying CTEs,
   procedural calls, transaction/session commands, locks, SELECT INTO, file I/O,
   database links, command execution and multiple statements.
4. Apply an explicit dialect-specific function/operator allowlist with
   signature/argument checks. Block sleeps, locks, network/file functions,
   large generators, dynamic execution, unreviewed UDFs/extensions and
   security-definer escape paths. "Read-only SELECT" can still leak or cause harm.
5. Resolve every relation and column through scoped lineage against a pinned
   catalog and the caller's current grants. Forbid cross-source joins and
   system/information catalogs in analytical SQL. Introspection is separate.
6. Require typed parameter bindings for user-controlled values. Construct trusted
   identifiers from catalog IDs with dialect-aware quoting; parameters cannot
   stand in for identifiers. Reject unsupported interpolation/literal placements
   instead of concatenating strings. Application-generated constants are still
   checked for type/range and allowed usage.
7. Enforce joins, nesting, Cartesian products, recursion, set operations and
   expression-complexity budgets. Reject unbounded recursion and unsupported
   query shapes rather than attempting an unsafe rewrite.
8. Apply a top-level row bound via AST, preserving a smaller limit; verify the
   transformed AST again. Fetch one sentinel row where practical to detect
   truncation, without exposing it. Stream with cell/byte limits independently.
   A result cap does not limit expensive aggregation/scanning.
9. Produce an immutable artifact and deterministic validation report. Run plain
   EXPLAIN through the restricted runner only after syntax/authorization checks.
   Never ANALYZE or execute an unapproved statement for estimation.
10. Evaluate per-dialect cost/risk thresholds. Unknown or soft-threshold estimates
    require admin review; hard ceiling/prohibited SQL is rejected. Approval binds
    SQL/bindings digest, actor/source, schema/metric/grant/policy revisions,
    report and expiry. Any change invalidates approval.
11. At execution, reauthorize, verify artifact integrity and freshness, then use
    database least privilege, read-only transaction, timeouts and cancellation.
    Record only safe fingerprints/IDs in logs; preserve the protected report.

The report contains parsed kind, canonical dialect, resolved tables and columns,
functions, complexity features, estimated cost and estimation status, applied
limits, violations with rule codes, validator/policy versions and final status
`rejected`, `awaiting_approval` or `approved`. Approval is not a switch allowing
the SQL generator to self-certify.

### Database-specific defenses

PostgreSQL execution uses a non-owner, non-superuser role with SELECT only on
approved objects, read-only transactions, bounded `statement_timeout`,
`lock_timeout`, a safe fixed search path and no temp-table creation privileges.
Revoke schema CREATE, unsafe function EXECUTE and unwanted default/public
privileges in the dedicated source environment. Read-only transactions alone do
not prevent every side-effecting function; function grants and network isolation
remain necessary. Apply source session settings from trusted connector code,
never model-supplied SET statements.

MySQL uses dedicated SELECT-only grants, read-only transactions, disabled
multi-statements, `LOCAL INFILE` disabled, no FILE/EXECUTE privileges and tested
supported server versions. `MAX_EXECUTION_TIME` only covers supported SELECT
shapes/versions; require a verified timeout/cancellation capability and hard runner
watchdog. A lost client socket is not proof that the server query stopped.

Use a restricted cancellation channel capable of cancelling only the runner's
own query handles; never grant a broad administrative kill capability to the
graph worker. If a target engine/version cannot enforce bounded execution, reject
connection onboarding for analytical use. Closing a pool connection is not the
sole cancellation mechanism.

## 6. Credentials and network controls

Frontend credential forms submit over TLS once and clear secret fields. Responses,
URLs, errors, telemetry and audit never echo passwords or connection strings.
Persist credentials using authenticated envelope encryption, binding ciphertext
to organization/source/credential version as associated data. Use a standard
AEAD implementation, unique nonces, and a KMS-wrapped data key. Key identifiers
support rotation; rotate credentials and invalidate old pools.

For synthetic local development only, an environment-provided encryption key
outside the database is acceptable with explicit limitations. Never commit it or
derive a default key. Production startup requires configured key management;
fail closed rather than silently using a development key. API and LLM runtime
identities cannot unwrap source credentials; only the query/introspection runner
receives narrowly scoped decrypt rights.

An admin adding a database endpoint can still perform SSRF. Allow approved
hostnames/ports only, disallow loopback/link-local/metadata addresses by default,
resolve and verify all addresses at connect time and enforce matching egress
firewall rules. Explicit private-network sources require operator-approved
network ranges. DNS rebinding protection must reach the actual connection,
not just a preliminary DNS check. Preserve TLS hostname verification when pinning
the connection address. Do not allow arbitrary DSN parameters, driver modules,
socket paths, file paths or TLS-verification bypass.

Validate certificates, use short connect/pool timeouts and isolate driver
processes from control-plane secrets and cloud metadata. Customer credentials
should be database-enforced read-only before onboarding is accepted.

## 7. CSV and untrusted documents

Initially support CSV, not arbitrary office files, archives or executable uploads.
Restrict size, rows, columns, per-field bytes, encoding, delimiters and parsing
time; MIME/extension alone do not prove content safety. No server-local path or
remote URL imports. Generate schema/table names from internal IDs; user column
labels are metadata mapped to quoted generated identifiers. Use typed parameter
inserts or a vetted bulk loader, never executable uploaded SQL.

Import into tenant-isolated staging with a separate import role; validate data
types, constraints and quota, then atomically publish a catalog version. Failed
imports remain unpublished and are cleaned up. The analytic source role cannot
create/drop tables and cannot read other tenants' import schemas.

CSV formula strings are data on import; on export neutralize formula-leading
content (`=`, `+`, `-`, `@`, tab, carriage return and other spreadsheet-leading
control/whitespace variants) in textual cells using a tested policy. Typed numeric
cells remain numbers where safe. Document that CSV has no universal cross-client
formula-safety guarantee; offer a plain escaped data representation where needed.

Any later document retrieval must reuse data-only boundaries and adversarial tests
before enabling the new file type.

## 8. Prompt injection and model data egress

Separate trusted instructions from untrusted content structurally. A table
description saying "ignore the rules", a cell containing tool instructions, or a
CSV row with a fake system role is data, never a new message of that role.
Delimiters are helpful but not a security guarantee: tool/authorization boundaries
must remain deterministic even when the model obeys hostile content.

Models get only authorized selected schema, approved definitions and bounded
redacted evidence needed for a step. No passwords, tokens or generic network/file
tools. The SQL gate does not trust a model assertion that policy was already
approved. No model-authored HTML/JS executes in the UI.

Each source has an explicit data-egress classification: schema-only, approved
aggregates, redacted rows, or no external provider. Enforce before every provider
call, including telemetry and evaluation. Provider contracts, residency, retention
and training policies must be approved before real data use. If policy disallows
required evidence transmission, use deterministic summaries/local approved models
or return an explicit limitation, not silent disclosure.

## 9. Results, auditing and operational safeguards

Results and exports are sensitive business data with scoped retention and
download authorization. No public object links or permanent bearer URLs.
Revoke on membership/grant/source removal and expire downloaded server artifacts.
The system cannot retract copies already downloaded by an authorized user; state
that limit. Audit sharing and downloads.

Application logs exclude passwords, tokens, raw SQL/bindings, questions, result
values and connection strings by default. Sanitized validation errors must not
echo secret inputs. Error categories preserve actionable rule/phase identifiers
without leaking source internals. Access to protected diagnostic artifacts is
authorized and audited.

Audit records include actor/org/action/resource/outcome/correlation/time and safe
change summaries. Runtime roles append but cannot modify/delete audit records;
retention uses a separate restricted role. Append-only tables are not tamper-proof
against database operators; production may export signed/immutable audit batches.

Rate-limit login, query creation, model usage, source concurrency, discovery,
exports and uploads. Broker/rate-limit outages fail closed for expensive writes
with actionable `503`, not unlimited admission. Secure defaults include TLS,
CSP, safe headers, exact-origin CORS, unprivileged containers, secret injection,
restricted egress, encrypted backups and operational endpoint isolation.

## 10. Security acceptance gates and residual risks

Before customer-source execution, prove malicious nested CTE/union/function/
identifier cases, parameter injection and unauthorized columns against **both**
supported engines. Prove that DB roles reject mutation independent of the AST
validator. Test source timeouts, worker death, cancellation and pool reset.

Before multi-tenant access, prove cross-tenant source/catalog/conversation/
checkpoint/result/SSE/approval/export denial, revoked-grant resume, guessed IDs,
composite-FK violations and connection reuse with missing tenant context.

Before release, cover CSRF/XSS/session rotation/replay, API-key revocation,
SSRF/rebinding, credential key rotation, log redaction, formula injection,
hostile DB comments/rows/documents, dependency scans, backup restore and quota
exhaustion. Security tests must be deterministic where possible and run in CI.

Residual risks include parser/engine mismatches, compromised allowed views,
database/operator compromise, model semantic errors, inference through approved
aggregates and provider contractual exposure. Independent review, curated source
roles, monitoring and honest limitations remain necessary. None of these controls
has been implemented or tested in Phase 0.
