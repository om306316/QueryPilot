# Internal schema publication

`SchemaCatalogService` is a control-plane storage primitive, not a discovery job,
metadata API, trusted SQL catalog or execution capability. No runtime source
connection, credential unwrap, worker registration, endpoint or API-role grant
is added. Tests use synthetic documents and a real disposable control database;
they do not connect to a customer's database.

## Immutable history and bounded head

Migration `0009_schema_versions` adds:

- `schema_versions`: tenant/source/immutable credential and creator-member
  composite ownership, source revision, catalog revision, canonical bytes,
  SHA-256 digest and creation time.
- `source_catalog_heads`: one tenant/source head referencing a same-source
  version. The catalog revision is derived from that version, not duplicated.

Both tables enable and force tenant RLS. A schema version's bytes must occupy
1 through 1,048,576 bytes and match PostgreSQL's computed SHA-256. A statement
trigger rejects UPDATE/DELETE/TRUNCATE of version history, including zero-row
mutations. Head removal/truncation also rejects. A separate row trigger requires
the first head to reference revision one and subsequent heads to advance exactly
one, without changing tenant/source. These are invoker functions with a fixed
`pg_catalog` search path and qualified application tables.

Unique per-source revisions and a database check limit each source to **20
lifetime versions**. There is no eviction, overwrite, reset, automatic retention
or duplicate-content collapse. The twenty-first publication fails closed.
Production retention/quotas require an explicit future policy and migration;
operators must not disable triggers to work around the ceiling.

The database checks byte integrity and relational ownership, not canonical JSON
or source truth. Publication also decodes/validates the
[canonical document](catalog-document.md). Future readers must decode again and
must not trust arbitrary direct writes or infer that immutable bytes prove real
schema facts. Privileged database administrators/migration owners are outside
the runtime-role boundary.

## One transaction, explicit authority

A trusted internal producer captures source eligibility and the expected catalog
revision before discovery. Publication validates the document, then:

1. Acquires the existing organization lock and revalidates live identity and the
   explicit `catalog.read` grant in the **same transaction**.
2. Requires live source-management administration; query eligibility alone,
   analyst catalog eligibility and API keys are insufficient.
3. Compares the complete observed source/member/grant/user/credential fence and
   expected head revision. Stale discovery does not revive after explicit regrant.
4. Inserts a complete version, advances the head and records
   `source.catalog.published` against the new version ID atomically.

The shared in-transaction source authorizer is also used by existing source
eligibility checks. It does not open another session while the organization lock
is held. Membership/grant/source writers use that organization lock; global user
revision is checked live at authorization, not a promise to cancel already
in-flight transactions. Publication does not increment the source revision or
invalidate otherwise current grants. Concurrent publishers using the same
observation have one winner. An audit failure rolls back both history and head.
There is no automatic retry after an uncertain commit acknowledgement.

The producer remains a trusted internal caller: passing an observation and valid
JSON is not proof that discovery actually happened. Signed dispatch/runner
provenance, object/column policy and safe connection/key boundaries remain
separate prerequisites.

The returned receipt contains identifiers, revisions and digest, not raw
metadata. `head_revision` is only an administrator-plus-grant protected CAS
observation; it may report an old head's revision after credential rotation and
explicit regrant. It does **not** make that old document current. No method
retrieves a metadata document for members. The separate
[column-policy service](catalog-columns.md) implements a filtered metadata-read
boundary with live head/source/credential checks and explicit column policy.
Any future admission path still needs its own complete authorization and source
proof. Neither a publication receipt nor a content hash authorizes SQL.

## Verification

Local focused cases cover malformed/exhausted input and explicit transaction
ownership. Actual PostgreSQL cases cover complete persistence, least-privilege
writer payload-read denial, RLS/composite ownership, revision-fence invalidation,
admin/grant/key ceilings, audit rollback, concurrent CAS, immutable history,
monotonic heads and byte/digest/lifetime bounds, including an exact one-MiB
canonical document round trip. All seven offline cases pass; full local
backend/AI regression passes 405 cases with 67 integration skips. Ruff and mypy
(82 files) pass; OpenAPI is unchanged. Actual private Actions
[47429073367](https://github.com/om306316/QueryPilot/actions/runs/47429073367)
passed at `7dbaec7ab9fbcc626ffaace07d2e4bcc652bf6f2`: all 472 backend/AI cases,
including the 14 new PostgreSQL cases, 32 frontend cases, migration/drift,
Redis/worker, actual source TLS, Compose and Chromium. This verifies the internal
storage boundary, not a connected discovery or execution workflow.
