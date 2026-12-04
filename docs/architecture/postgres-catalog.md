# Internal PostgreSQL metadata discovery

`backend/app/connectors/postgres_catalog.py` is an internal, metadata-only
primitive. It does not open connections, decrypt source credentials, call a
model, query business rows, create a trusted/versioned catalog or enable an
application endpoint. The caller still owes live source eligibility, explicit
object/column authorization and source-enforced row isolation. No current
API/worker invokes it.

## Deliberately narrow admission

Only PostgreSQL 17 is admitted for this increment, matching the actual acceptance
service and its MAINTAIN privilege semantics. Other major versions reject rather
than silently assume compatible catalog/permission behavior.

Selection is an explicit tuple of 1-32 unique schema/table pairs with supported
ASCII identifiers; system schemas, SQL text, aliases and unbounded enumeration
are rejected before SQL. The existing connection must be idle. Its physical
session identity must equal its active identity: SET ROLE is not a way to hide an
owner/superuser session. Superuser, BYPASSRLS, database/role creation, replication,
any other role membership and database CREATE/TEMPORARY privileges reject.

Every selected object must be an ordinary table with schema usage and full-table
SELECT, without ownership/membership or write/reference/trigger/MAINTAIN rights.
Views, foreign tables, partitioned tables and either side of inheritance reject.
Parent-table SELECT can otherwise reach undeclared child relations; checking only
the requested table name would be insufficient. Partial column-only database
grants are not supported here. These are conservative necessary checks, not a
complete proof of safe function/parameter permissions, source RLS or tenant policy.

## Bounded snapshot and output

The function opens a repeatable-read, read-only transaction, pins `pg_catalog`
search path and applies statement/lock/idle deadlines plus an outer asynchronous
request budget. Driver failures are sanitized; cancellation is not deliberately
swallowed. Cleanup/network/process enforcement still needs the future isolated
runner; this is not evidence of hard cancellation under every transport failure.

Queries use static, catalog-qualified SQL and bound schema/table/OID values,
never interpolated identifiers or supplied SQL. They return only selected
relation columns (name, PostgreSQL type display text, nullability), primary-key
column order and foreign-key column order/validation flags where **both** ends
are selected. Dropped attribute-number gaps and composite key order are retained.
A NOT VALID foreign key is not presented as validated integrity. Links outside
the selection are deliberately absent; no claim of global schema completeness
is made.

Limits are 512 columns per table, 2,048 total columns and 128 selected-scope
foreign keys. Queries retrieve one sentinel beyond each applicable inventory
limit; oversized output fails instead of silently truncating. Unsupported
metadata, duplicate identifiers/OIDs and invalid key positions deny. No partial
catalog is returned after rejection.

There are no samples, row counts, statistics values, comments, arbitrary
expressions or database connection settings in the output. PostgreSQL type text
and every discovered name remain **untrusted metadata**, not instructions or SQL
fragments. Column type discovery is not executable operator/function safety
approval. The returned frozen `DiscoveredCatalog` is intentionally distinct from
the SQL gate's already-authorized relation input.

## Remaining boundaries

There is no control-database schema-version storage, atomic refresh publication,
source/credential revision binding, object/column grant filter, semantic
annotation, lineage/profile/index/unique-constraint inventory, schema browser or
analytical execution. A future caller must obtain a fresh pinned transport under
the source policy, reauthorize at use, publish an immutable tenant-owned snapshot
and separately build a filtered SQL catalog. Metadata and DDL can change after
inspection; execution needs its own pinned-version/drift defenses.

Offline cases exercise pre-I/O selection/server/connection guards, bounded
metadata, key positions, static binding, sanitized driver errors and cancellation.
Disposable PostgreSQL cases use the accepted isolated synthetic source and a
separate actual login reader; they check columns/PK/FK, composite ordering and
dropped columns, unvalidated constraints, omitted out-of-scope edges, owner/
switched-session/write/MAINTAIN/ungranted/view/inheritance denials and wide-table
rejection. Record actual acceptance only after observing the complete CI gate.

Local regression passes 367 backend/AI cases with 53 integration skips; all 32
offline catalog cases, Ruff and mypy (79 files) pass. The ten new actual
PostgreSQL cases passed in
[actual acceptance](https://github.com/om306316/QueryPilot/actions/runs/47423151253)
at `2acd7761de6738c65abc8d5a3bed29021a846ecc`. The complete run passed 420
backend/AI cases, 32 frontend cases, migrations/drift, Redis/worker, audits, real
TLS, Compose and Chromium. The local host did not run PostgreSQL.
