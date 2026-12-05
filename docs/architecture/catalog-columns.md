# Explicit object/column metadata policy

The internal `ColumnPolicyService` adds a second authorization boundary after
source eligibility. The service does not connect a source, grant row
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

The service's raw metadata reader needs SELECT on stored schema bytes;
that is **not** added to the publication-only writer. The optional development
metadata API role now requires the explicit grants below.
There is no general unfiltered metadata-read method. The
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

## Development metadata delivery

The separately gated `QUERYPILOT_CATALOG_METADATA_ENABLED=true` adapter requires
local authentication and development/test mode; production activation is
rejected. Default configuration and Compose keep it disabled. The platform
response reports actual initialized metadata-service availability, not source
connectivity. Startup rejects privileged/owner roles and any runtime role able
to SELECT source envelope fields, including inherited privileges. Native
discovery is not registered with the API and no decryptor is constructed.

After restricted [local authentication setup](../deployment/local-auth.md), the
metadata role needs these additional grants, using the actual restricted role:

```sql
GRANT SELECT ON data_sources, source_grants, source_catalog_heads, schema_versions
  TO querypilot_api;
GRANT SELECT, INSERT ON source_column_policies TO querypilot_api;
GRANT UPDATE (enabled, revision, eligibility_revision, catalog_version_id, policy_payload)
  ON source_column_policies TO querypilot_api;
```

Existing authentication grants supply current identity, organization-lock and
audit authority. Do not grant source ciphertext SELECT. Forced RLS still applies
to schema bytes; HTTP delivery must always pass the policy service.

`GET /api/v1/data-sources/{source_id}/catalog` requires a live cookie identity,
explicit current `catalog.read` eligibility and current column policy, including
for administrators. It returns only the selected metadata and fully visible keys,
with `Cache-Control: no-store`. Read-only API keys remain denied. Authenticated
administrators can `POST .../catalog/column-policies` with exact membership,
column selection, observed policy/eligibility revisions and catalog-version UUID;
`DELETE .../catalog/column-policies/{policy_id}?expected_revision=N` disables it.
Both require Origin/CSRF/rate-limit checks and fresh service authorization.
These routes manage only `catalog.read`; a query-scoped policy UUID cannot be
revoked through them. Invalid selection returns 422, changed revision 409,
unavailable authority 403 and corrupt stored metadata/policy 503, never empty
success. Disabled delivery returns 404.

The `/catalog` page permits any signed-in role to request its explicit selected
metadata by source UUID. It renders untrusted types as React text, stores results
only in component memory, clears them on source/identity changes and before
re-reading, aborts obsolete requests, and performs no automatic retry. No rows,
SQL, source target or credentials are requested. Browser storage and query/
mutation caches are not used for metadata. This is a manual development read
surface, not a complete semantic catalog explorer or policy-management UI.

Bootstrap still requires an operator-published catalog and known version UUID,
followed by explicit eligibility and column selection. No implicit bootstrap
grant, discovery endpoint, catalog refresh, model metadata consent or analytical
execution is added. Publishing a new version invalidates old policies until
explicitly reapproved.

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

The separately gated metadata API and `/catalog` read surface passed in
[run 47472642816](https://github.com/om306316/QueryPilot/actions/runs/47472642816):
1042 backend/AI cases, 37 frontend cases, and the connected default-disabled
Compose screen. Enabled browser-to-metadata delivery remains a separate gate.

The enabled-browser fixture uses an explicit test-only seed command and a
second isolated Compose acceptance stage. The normal runtime stays disabled.
Only synthetic stored metadata is published; no source connection, model call
or query permission is part of this fixture. The seed command requires test
mode and `--confirm-disposable-database`, is mounted read-only for CI rather
than bundled into the runtime image, and must never target a customer database.

The enabled-browser path and fixture cleanup were accepted in coordinator-verified
[run 47478094831](https://github.com/om306316/QueryPilot/actions/runs/47478094831)
at `13ed2b4942b34d86f8f5d1413695904bee8cb3f6`; all three CI jobs succeeded.
