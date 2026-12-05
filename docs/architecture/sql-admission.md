# Initial PostgreSQL SQL admission subset

The [admission module](../../ai_engine/sql/admission.py) is an offline policy
component, **not an execution approval, SQL endpoint or query runner**.
Its result explicitly says `requires_execution_gates`. Analytics remains disabled.

## Trusted inputs and supported shape

The caller supplies one immutable-schema-version relation with already-authorized
base-table columns. This is a trusted internal catalog input, not a way for a
model/request to nominate its own grants. Catalog discovery, live source/grant
authorization and artifact signing/expiry are not implemented here.

The initial PostgreSQL grammar permits one schema-qualified base table, optional
table alias, explicit authorized columns, comparisons/boolean/arithmetic
expressions, NULL tests, GROUP BY/HAVING/ORDER BY and COUNT/SUM/AVG/MIN/MAX.
COUNT(*) is the only supported star. Qualified functions, arbitrary UDFs,
casts, windows, DISTINCT, CTEs, joins, nested queries, set operations and
other shapes are rejected, even when harmless. MySQL is not supported.

An exact node-class and node-argument allowlist walks the entire AST. Every
column in predicates, grouping, aggregate arguments and sorting is authorized.
Only a direct ORDER BY projection alias gets alias resolution; aliases cannot
grant access in WHERE/HAVING or other expressions. PostgreSQL unquoted
identifier case-folding is applied before canonical quoting. Identifiers are
restricted to ASCII letters/digits/underscores and 63 characters; system schemas
are forbidden in the trusted relation as well as query relation matching.
Source schemas/types/functions/views still need an independent trust review.

## Values and budgets

All data literals require named typed bindings; only a positive integer top-level
LIMIT and syntactic NULL are allowed constants. Bindings are never concatenated
into SQL. Names must match exactly, with no extras or duplicates. Supported
immutable values are text, signed 64-bit integers, finite floats, bounded finite
Decimals, booleans, dates, timezone-aware datetimes and NULL. This does not yet
prove compatibility with actual catalog column types.

The query budget is 8,192 UTF-8 bytes, 256 AST nodes, nesting depth 16,
32 projections, 64 bindings and 4,096 bytes per text binding. A trusted row cap
is 1-1,000; a smaller existing LIMIT is preserved and a larger one is clamped
through AST transformation. Canonical PostgreSQL SQL is reparsed after rendering.
Row limits do **not** bound aggregation cost, locks or scan volume.

The result includes schema version, resolved column names, canonical SQL digest,
applied row limit and policy version. SQL and bindings are hidden from repr,
but remain sensitive internal values; do not log or serialize them to an
unprotected artifact. SQLGlot is pinned to 30.35.0 because the narrow dialect
adapter overrides unsupported-statement fallback to reject **before** its
raw-SQL warning can log. Any parser upgrade requires rerunning and extending
the corpus, not merely adjusting a version range.

## Remaining mandatory execution gates

This component does not produce a signed execution artifact or approval.
Source-enforced row isolation, vetted base types/objects, live tenant/source/
column grants, pinned catalog/metric/policy revisions, binding digest, expiry,
source-bound cost EXPLAIN/review, safe fixed search path, driver parameter adaptation,
read-only database privileges/transactions, independent timeouts/cancellation,
result byte/cell caps and cross-tenant artifact fencing remain separate gates.
No caller may execute the returned SQL merely because syntax admission passed.
A separate [bounded EXPLAIN estimate parser](explain-estimates.md) now implements
assessment and an internal, default-unregistered native plain-EXPLAIN adapter.
Neither establishes current control-plane authority, tenant row isolation,
artifact integrity or execution approval.

The PostgreSQL acceptance test runs canonical output with real bound values
against a disposable synthetic schema under SELECT-only/read-only controls.
It is not a customer connector or proof of a production execution boundary.
