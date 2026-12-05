# Bounded PostgreSQL EXPLAIN estimates

`ai_engine/sql/explain.py` parses **untrusted plain-EXPLAIN JSON** and assesses
estimates against explicit conservative thresholds. It never issues SQL,
connects to a database, proves a plan's origin or grants execution approval.
`within_estimate` deliberately does not mean safe, authorized or executed.

## Parsing and retained information

Input must be one UTF-8 JSON document with one top-level plan. Limits are
65,536 raw bytes, JSON depth 128, 256 plan nodes and plan depth 32. The predecode
depth guard respects quoted strings/escapes. Duplicate keys, nonfinite numbers,
missing estimates, coercible/bool/fractional row counts, invalid children and
unknown node types reject with static rule IDs. Supported nodes cover the
ordinary single-table scan/aggregate/sort/limit subset, not foreign/custom scans,
functions, writes or a general PostgreSQL planner grammar.

Costs retain exact Decimal values with bounded precision/exponents. Counts and
widths are bounded nonnegative integers. The result retains root total cost,
maximum estimated row count across **all** nodes, maximum node rows times row
width, node count/depth and a SHA-256 identity of the input bytes. Query text,
relation/index names, filters and other raw fields are not returned or logged.
The digest is unkeyed integrity/identity, not source attestation or a signature.

Output carrying execution/actual-row fields rejects. This check cannot undo a
query already run by a caller: a future dispatcher must use plain
`EXPLAIN (FORMAT JSON, COSTS TRUE)`, **never EXPLAIN ANALYZE**.

## Conservative policy

Default soft/hard thresholds are respectively:

| Estimate | Soft | Hard |
|---|---:|---:|
| Root total planner cost | 10,000 | 100,000 |
| Maximum node rows | 100,000 | 1,000,000 |
| Maximum node rows times width, bytes | 67,108,864 | 268,435,456 |

These are explicit initial internal defaults, not measured production SLOs.
Policy values are validated and included in every assessment. Above a soft
threshold requires review; above any hard threshold rejects. Exact threshold
values remain in the lower tier. All exceeded dimensions are retained, and
hard rejection wins over review. A root LIMIT cannot hide a larger child's
estimated cardinality.

PostgreSQL cost units are **not money or milliseconds**. Rows times width is an
estimated row-volume signal, **not actual memory, wire bytes or total work**.
Statistics can be stale, wrong or adversarial; parallel plans can report
per-worker quantities. Even a low estimate can run slowly or return huge cells.
No automatic approval or human-review workflow is implemented by this parser.

## Verification and prerequisites

`ai_engine/tests/test_explain.py` covers exact decimal and row/volume boundaries,
all-child inspection, unsupported/executed/malformed plans, unknown estimates,
duplicate/invalid JSON, numeric representation, exact byte/node/depth limits,
quoted escapes and invalid/inverted policy.

`ai_engine/tests/test_demo_postgres.py` adds a disposable PostgreSQL test which
obtains actual plain-EXPLAIN bytes for a fixed synthetic aggregate inside a
read-only transaction, then applies default and deliberately constrained
policies. It does not execute generated analytical SQL or establish a runtime
connector. Locally it skips without an authorized PostgreSQL test service.
The [actual private integration gate](https://github.com/om306316/QueryPilot/actions/runs/47441742266)
passed this PostgreSQL case and all 660 backend/AI cases at
`29e61642b21f42435fccbcd131722503541109ac`.

Before any real dispatch, bind the exact current SQL/parameters, source,
credentials, grants, schema/metric versions and cost policy to a verified plan
producer. Implement immutable approvals/expiry, tenant-owned jobs and effect
records, source-enforced row isolation, restricted objects/types/roles, read-only
transactions, server settings/timeouts, bounded fetch/cells/results and
cancel/reconciliation. This parser is only one offline prerequisite.

## Internal native estimate adapter

`backend/app/connectors/postgres_estimates.py` now obtains plain EXPLAIN through
an explicitly supplied connection and trusted query-visible `AuthorizedRelation`.
It re-admits the canonical SQL and compares all admission fields before any
connection access, rejecting stale digests/catalog pins/projections/limits.
Bindings remain driver parameters, never interpolated SQL. It fixes
`ANALYZE FALSE`, `VERBOSE FALSE` and `FORMAT JSON`; no analytical SELECT is sent.
The JSON loader preserves wire bytes for the existing strict parser. Only the
bounded assessment is returned, not raw filter/SQL/relation/index details.

The PostgreSQL 17 adapter requires an idle connection, repeatable-read/read-only
transaction, fixed `pg_catalog` search path, five-second statement/idle timeouts,
one-second lock timeout and a ten-second overall bound. Shared native catalog
guards reject privileged or switched/member roles, database CREATE/TEMP rights,
relation ownership/table or column write/MAINTAIN rights,
ungranted/non-base/inherited tables.
An ACCESS SHARE lock holds the inspected relation against concurrent structural
changes during planning. Transaction/context errors return static failures;
the caller owns connection closure and cancellation/reconciliation.

This is **not registered in an API/worker or connected to a credential resolver**.
The supplied relation is a trusted internal input, not caller-declared authority.
The adapter does not establish source-enforced tenant row isolation, current
control-plane grants, exact parameter/artifact signatures, approval/expiry or
safe source policy/type/function semantics. Read-only EXPLAIN is not a sandbox
for adversarial source objects or policy functions. These independent gates must
precede any live planning; estimate disposition never grants query execution.

Seven offline cases reject altered admission fields or query-column projection
before connection access. Seven native cases cover actual parameterized
non-ANALYZE plans at all three estimate dispositions and unsafe source
roles/transactions, while retaining a usable connection after rollback.
Actual integration acceptance is recorded in the implementation tracker.
