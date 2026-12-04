# Explicit object/column metadata policy

The internal `ColumnPolicyService` adds a second authorization boundary after
source eligibility. It does not expose a route, connect a source, grant row
access, produce SQL-admission inputs or enable analytical execution.

## Explicit selection, no implicit access

Each same-tenant source/membership/scope has at most one stored column policy.
It references the matching source-eligibility subject/scope and an immutable
same-source catalog version through composite foreign keys. Forced tenant RLS,
positive revisions and a 256-KiB policy-byte ceiling apply independently of
service selectors. The unique policy key is a subset of the existing bounded
source-grant inventory; policies do not add unbounded per-table/per-refresh rows.
Disabling a policy retains its row and increments its revision.

The administrator must already have live source-management permission **and**
explicit `catalog.read` eligibility to manage policies. A target must have current
enabled eligibility for the requested scope and an enabled user/membership.
Viewer query eligibility remains prohibited. A query-scoped column policy does
not imply catalog visibility; catalog-scoped policy does not imply query access.
Neither administrators nor otherwise eligible source users receive implicit
object/column access. API keys remain denied.

Grant/update requires the observed policy revision (zero only for new policy),
target eligibility revision and exact current catalog-version ID. Selection is
an explicit nonempty tuple of known relations and known, unique column names.
There are no stars, implicit all-tables/all-columns rules or partially accepted
unknown names. Relation/column inventory bounds come from the canonical catalog.
Canonical sorted version-one JSON stores the selection without type/SQL text.
Stored policy decoding is strict, bounded and canonical; malformed, extra,
duplicate, coercible or unknown data fails with a static non-echoing error.

Source/member/eligibility changes require explicit reapproval. Even disable then
reenable of eligibility does not revive old column policy. Every new catalog
version requires explicit column-policy reapproval, **even if its content hash
is unchanged**. This conservative development behavior avoids silently granting
changed schema semantics. Credential rotation also requires a fresh catalog
bound to the new source/credential revision before policy reapproval. No policy
is silently migrated to a new version.

## Filtered reads, not executable catalogs

`read_metadata` reauthorizes the caller and catalog eligibility in one
organization-locked transaction, requires enabled matching column policy,
compares its eligibility/catalog bindings, and checks the head's live
source/credential revision. It then strictly decodes both documents and returns
only selected relations/columns. Physical column and composite-key order are
preserved. A partial composite primary key is omitted rather than invented.
Relationships are included only if both endpoints and every component are
visible. Physical FK constraint names are never returned, because arbitrary
constraint labels can reveal unrelated private naming.

Successful policy mutations and metadata reads are audited by IDs only, in the
same transaction. Audit failure prevents a receipt or metadata result from being
returned. Revocation does not need a healthy policy payload, so a corrupt/stale
stored selection can still be explicitly disabled by an eligible administrator.
Unknown commit acknowledgement is not automatically retried.

The service's raw metadata reader needs internal SELECT on stored schema bytes;
that is **not** added to the publication-only writer or the deployed API role.
There is no general unfiltered metadata-read method or new HTTP endpoint. The
returned `CatalogMetadata` is a distinct, grant-filtered **untrusted metadata**
type, with no conversion to SQL authorization. Type display text and metadata
remain data, not prompt instructions or executable identifiers/expressions.

This is not source/producer attestation, source-enforced row isolation, live
schema-drift detection, inference protection or model-egress approval. Query
scope can be configured as policy but is not consumed by an analytical runner.
Any future runner/admission path must independently recheck all scopes, versions,
logical columns in every SQL clause, role/row proof and immutable artifacts.
Consumers must not cache metadata across revoked/changed access without live
reauthorization. Global user revision is checked at authorization; already
in-flight transactions are not retroactively canceled.

## Verification

Offline cases cover exact projection, hidden relation/key suppression, constraint
name removal, preserved ordering, invalid selection and strict/corrupt policies.
PostgreSQL cases cover admin/key/subject boundaries, independent scopes, live
revocation, catalog/credential/member/eligibility invalidation, one-winner CAS,
atomic auditing, corrupt-policy revocation, RLS/composite ownership and byte caps.
All 27 offline cases pass. Full local backend/AI regression passes 432 cases
with 78 integration skips; Ruff and mypy (85 files) pass and OpenAPI is unchanged.
Initial actual acceptance found an older immutability test's FK-dependent
TRUNCATE setup, not a policy failure. The test was corrected to reach the
unchanged immutable trigger. Actual private Actions
[47433046845](https://github.com/om306316/QueryPilot/actions/runs/47433046845)
passed at `e7181c84f77dfea91108d0f19a7c207a94ab1b38`: all 510 backend/AI cases,
including eleven new PostgreSQL policy cases, 32 frontend cases, migration/drift,
Redis/worker, actual source TLS, Compose and Chromium. No analytical execution
or new connected-source workflow was tested or enabled.
