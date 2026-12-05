# Source-bound approved semantic metrics

The development adapter stores business definitions, not results or executable
SQL. `QUERYPILOT_SEMANTIC_CATALOG_ENABLED=false` is independent of question,
catalog-reader and intake registration gates. Activation requires local dev/test
authentication; production rejects. Startup denies owner/privileged and source
ciphertext-reader roles. The API constructs no model factory, SQL compiler or
analytical worker. An independent internal planning service is described below.

## Definition and authority

The immutable typed format supports a single ordinary relation, its exact visible
primary-key grain, a timezone-aware timestamp date basis, up to four named column
dimensions and up to four text-equality filters. `sum` requires an exact decimal
column, explicit currency column and ISO currency code; `count_rows` has no
currency or implicit monetary conversion. Currency is a separate equality
constraint, never a guessed global assumption. Raw SQL, expression strings,
joins, floating-point monetary sums, timezone-less dates, duplicate bindings and
conflicting currency filters reject. Filter values are data, not instructions or
executable expressions. The format does not yet execute or validate numerical
results; it cannot prove a user's description matches real business processes.

An administrator needs **both** current source `catalog.read` eligibility and
explicit current selected-column policy to draft or approve. Admin role alone
does not disclose source columns. Every referenced column and the declared key
must be visible. Publication reuses the same source/identity locks and filtered
catalog loader as metadata delivery; each definition pins the immutable catalog
version and SHA-256 canonical payload. API-key identities are not source actors.

`metric_versions` is an append-only source/key history: at most 32 keys per source,
20 revisions per key, and 8192 canonical bytes per definition. A source slot and
same-source predecessor FK enforce the bounded one-step sequence; an organization
lock serializes concurrent application writers. `metric_approvals` separately
records the exact latest version and administrator's current identity revisions.
Forced tenant RLS, composite source/catalog/actor FKs, payload digest checks and
UPDATE/DELETE/TRUNCATE rejection protect both tables. Database INSERT guards
require current administrator and current unrevoked source/catalog. Approval also
rejects an older draft when a newer draft exists.

Drafts do not silently become approved. A new draft leaves the latest approved
version active until explicitly approved. Approval replay returns the original
approval without duplicate mutation/audit. All mutations and reads commit their
audit in the same transaction. Lost draft responses must not be blindly retried:
the expected revision detects a possible prior write rather than duplicating it.

Reads reauthorize the present viewer, current source and exact column policy,
and return only the latest approved definition. Hidden columns or a changed
catalog invalidate delivery; there is no fallback to an older approved schema
or automatic formula rebinding. Approval is an organizational historical
decision, not continuing authority from the approver's session. It is **not**
query execution, source row isolation or metadata-egress consent.

## Development API and grants

- `POST /api/v1/data-sources/{source_id}/metrics`: definition plus
  expected metric revision and catalog-version UUID; returns a draft receipt.
- `POST /api/v1/data-sources/{source_id}/metrics/{key}/versions/{id}/approve`:
  expected exact latest revision/catalog; returns the approved definition.
- `GET /api/v1/data-sources/{source_id}/metrics/{key}`: reauthorized latest
  approved definition only.

Mutations require cookie authentication, Origin/CSRF and the existing Redis rate
limit. Responses are no-store and metadata-only. The runtime needs the existing
source/catalog/identity/audit grants plus:

```sql
GRANT SELECT, INSERT ON metric_versions, metric_approvals TO querypilot_api;
```

No history UPDATE/DELETE, credential SELECT, job mutation or worker-lease grant
is necessary. The default-disabled `/metrics` reader validates exact source/key
receipts, renders metadata as React text and retains it only in component state.
It clears/aborts on selection and identity changes, never retries or puts
definitions in query/mutation/browser storage. There is no draft/approval UI yet.
The browser acceptance fixture adds a separate synthetic
`ledger.entries` catalog with explicit metadata selection, never a connection or
query grant, and exercises draft/denied-before-approval/approve/read via the real
cookie-backed browser request context, then reads approved meaning through the
actual reader page. It does not claim a metric-management UI.

## Internal deterministic query planning

`services/metric_plans.py` compiles the latest approved definition into a bounded
set of SQLGlot ASTs. In one organization-locked transaction it loads the current
`catalog.read` projection and approved metric, checks the caller's expected exact
metric-version UUID, then independently authorizes `query.execute` and its
current selected-column policy. All formula, grain, date, selected dimension and filter
references must remain visible in that query projection. A missing, narrowed,
revoked or grant-revision-stale policy rejects; catalog-only access is not query
authority. Approval is pinned to the current catalog; changed catalogs never
silently rebind the formula. The returned immutable observation records the
metric/approval UUIDs, source fence and query-policy ID/revision/catalog binding.

An explicit aware reference instant and IANA timezone freeze one to six complete
calendar months. Each query uses half-open UTC boundaries derived from those
local months, including DST, rather than elapsed-day or live-clock guesses.
`SUM` constrains the exact approved currency and decimal amount; `COUNT(*)`
does not infer a currency filter. Approved text filters, currency and all date
boundaries are named bindings, never interpolated SQL literals. Dimension
columns are grouped and ordered deterministically by approved aliases; the
reserved output alias `metric_value` rejects collisions. A bounded integer
LIMIT is the only SQL literal.

Each generated PostgreSQL SELECT goes through existing independent SQL
admission and canonical reparse. Its relation allowlist includes only required,
currently query-visible columns, not the entire catalog. Successful planning
commits `source.metric.planned` against the exact metric version before releasing
the plan; an audit flush/commit failure releases no SQL observation. SQL and
bindings are omitted from object representations.

This is **not an execution artifact or authorization token**. Both the plan and
its admissions retain `requires_execution_gates`. There is no planning HTTP
endpoint, persisted SQL artifact, default worker dispatch, source connection,
credential decryption or model call. A future runner must reauthorize current
identity/source/columns/catalog, verify source-enforced row isolation and read-only
privileges, apply EXPLAIN/risk/artifact approval, enforce deadlines/resource
caps, and preserve cancellation/uncertain-execution semantics. LIMIT bounds
returned groups, not aggregate scan cost; a full group-limit result must not be
treated as a complete population without the future completeness gate.

Focused offline cases cover sum/count, parameters including SQL-looking strings,
missing column authority, alias collision, row/fanout bounds and DST. Disposable
PostgreSQL cases cover current query grants/policies/revisions, metric/catalog
pins, tenant denial and audit rollback. A separate isolated synthetic ledger
executes admitted SQL in explicitly read-only test transactions and compares
currency/status/month-boundary results with independent expected rows. This is
reference correctness evidence, not acceptance of a production source runner.
Actual integration acceptance is recorded in the implementation tracker.

## Selected dimensions and durable candidates

An explicit dimension tuple selects exact approved friendly names only.
Duplicates, unknown names and non-tuple inputs reject; names are never guessed
or case-folded. An empty tuple means an overall aggregate, not grouping by all
available dimensions. The default `None` preserves original all-dimension
planning. Current `query.execute` projection must cover the selected formula,
grain, date, filters and dimensions, not unused dimensions.

`MetricPlanningService.plan_candidate` additionally requires the exact current
metric reference/revision, explicit SUM currency and canonical frozen calendar.
Only one, two or six complete months are supported. It recomputes and compares
the full UTC window rather than accepting supplied labels/boundaries.

`CandidateMetricPlanner` reads the protected owned checkpoint under a live
captured lease, derives the source/key/version from the immutable request metric
consent, and routes the candidate through current independent query authority.
The historical consent identifies the source; expired/revoked model policy
cannot grant or substitute for query permission, and model-profile revocation
does not revoke independently current query permission. Missing/revoked query
grants still reject. The lease/request is checked again before plan release.
No model/key/provider call, SQL artifact or source execution is introduced.
The plan remains `requires_execution_gates`.

## Remaining limitations

Actual [Actions 47497797200](https://github.com/om306316/QueryPilot/actions/runs/47497797200)
accepted this adapter at `2fb10bca3f6738ac1004909263c9344bb3853b7d`:
1082 backend/AI cases,47 frontend cases and three connected Chromium cases.
This includes actual PostgreSQL quotas/history/approval/current-policy cases,
the new migration and a cookie-backed draft/approval/reader flow on synthetic
stored metadata. It is not a live connector/model or analytical execution result.

There is no runtime source execution delivery, full-schema model consent, semantic
retrieval ranking, joins/ratios, synonyms, direct approval revocation, production
retention or metric-management UI yet. Catalog observations do not prove a live source has
remained unchanged since discovery. Those are release/runner boundaries, not
conditions this adapter silently bypasses. Live model/source execution remains
disabled.
