# Source credential protection and gated development registration

The [credential module](../../backend/app/connectors/credentials.py) is an
offline cryptographic foundation. A default-off development HTTP adapter and
the `/sources` screen now register encrypted credentials, list safe metadata,
replace credentials and revoke sources. Source connections remain disabled:
registration always reports **unverified**, not connected or ready for queries.

## Envelope contract

Each encryption generates an independent 256-bit data key and 96-bit nonce.
Standard AES-256-GCM protects a nonempty payload of at most 16,384 bytes.
The authenticated context binds organization, source and immutable credential
version UUIDs, with a versioned domain separator. The payload also authenticates
the wrapping-key identifier and wrapped-key digest. Swapping context, wrapping
metadata, nonce or ciphertext fails closed with a sanitized error.

`CredentialEncryptor` requires only a wrapping interface;
`CredentialDecryptor` requires an unwrapping interface. Plaintext and data keys
use secret-typed values. Envelopes hide binary fields from representations and
are internal storage values, never response/log DTOs. Python does not guarantee
zeroization of plaintext/key memory.

The wrapping provider is a trusted dependency. It must authenticate the supplied
context, validate key identity and sanitize provider failures; unavailable key
management must never fall back to plaintext or another key. No production KMS
provider or identity permissions are configured. Interface separation is not
process/IAM isolation.

## Synthetic development only

`DevelopmentKeyManager` requires an explicit environment, an explicit active
key identifier and one to four supplied 256-bit secret keys. It has no default
key, key derivation or automatic key generation. Production mode is rejected.
The operator must inject keys from outside the database/repository. Startup uses
one explicit key under the fixed identifier `development-v1`; it does not
establish a production policy or implement operational wrapping-key rotation.
Changing that configured key makes existing versions unreadable. Preserve it
outside the database for the lifetime of those synthetic records; do not generate
a fresh key at every development restart.

After completing [restricted local authentication setup](local-auth.md), set:

```text
QUERYPILOT_SOURCE_REGISTRATION_ENABLED=true
QUERYPILOT_SOURCE_ALLOWED_ENDPOINTS=[["db.example.com",5432]]
```

Separately inject `QUERYPILOT_SOURCE_WRAPPING_KEY` as base64-encoded random
32-byte material into the backend environment. There is deliberately no example
key or default. Docker Compose passes this variable through without supplying an
empty fallback. Never commit it, print it, or put it in a frontend variable.
The gate requires local authentication, development/test mode, a valid key and
a nonempty exact endpoint allowlist; production activation fails startup.

It uses authenticated encryption to wrap each data key, binding the context and
key identifier. Rotation selects a new active wrapping key while retaining old
keys for reads. Reencrypt into a **new credential version UUID** before retiring
an old key; retirement intentionally makes remaining old envelopes unreadable.
The internal store below implements revision-checked replacement; pool
invalidation and production key-retirement operations are not implemented.

## Internal versioned store

`SourceCredentialService` accepts a verified current administrator and a typed
PostgreSQL registration. The organization row lock serializes registration,
rotation and revocation with membership changes. Metadata holds only explicitly
unverified source information; username/password are encoded into secret bytes
and encrypted before insertion. It receives **wrap only**, never unwrap.
Provider work has a five-second timeout. Only the gated HTTP service is wired;
workers have no wrapping key or source execution path.

`data_sources` and `credential_versions` both force tenant RLS. Composite FKs
bind creator, source and current credential version to the same organization.
A mandatory deferred current-version FK allows atomic creation of the cycle
without committing an empty or foreign pointer. Credential versions reject
UPDATE, DELETE and TRUNCATE, including for the migration owner. Source metadata
is revision-checked; registration, pointer replacement/revocation and audit
commit together. Old encrypted versions remain immutable. Revocation is a
metadata tombstone, not ciphertext erasure.

Temporary conservative quotas include revoked sources: **50 source records per
organization**, **20 credential versions per source**. There is no cleanup
shortcut or automated deletion/retirement policy. Reaching either limit returns
a conflict and requires an explicit future retention design; do not delete
audit/versions or disable triggers to reset quotas.

The source writer needs SELECT/INSERT on `data_sources`, UPDATE only on its
`current_credential_id`, `revision` and `revoked_at`, INSERT on
`credential_versions`, and SELECT only on its `id`, `organization_id`, `source_id`
for inventory counting. It does **not** need SELECT on ciphertext or wrapped
keys. The disposable acceptance identity receives precisely these additional
grants, as does the gated browser-acceptance API identity. Development operators
must provision these explicitly for their restricted API role before activation:

```sql
GRANT SELECT, INSERT ON data_sources TO querypilot_api;
GRANT UPDATE (current_credential_id, revision, revoked_at) ON data_sources TO querypilot_api;
GRANT INSERT ON credential_versions TO querypilot_api;
GRANT SELECT (id, organization_id, source_id) ON credential_versions TO querypilot_api;
```

Use your actual restricted role name, not a database owner. The service receives
only the wrapping interface, but the development API process holds the wrapping
key: this is **not** a production runner-only decryption boundary. A future runner
needs separately scoped decrypt and database permissions, source grants and
live-revision fencing.

The optional [source eligibility grant API](../architecture/source-grants.md)
also requires its documented `source_grants` writer privileges. These do not
permit credential reads or make a source ready for execution.

The HTTP routes require live administrator authorization; scoped read-only API
keys cannot manage sources. Mutations also require Origin, CSRF and rate-limit
checks. Replacement/revocation require the observed revision and return conflicts
instead of silently overwriting. Responses contain metadata only, never source
username/password, connection settings or envelope bytes. The browser clears
credentials at submission and bypasses query/mutation caches for secret-bearing
requests; errors do not trigger automatic mutation retries. A lost response can
have an uncertain outcome: refresh metadata before entering credentials again.

Stored endpoints require an operator-owned exact host/port allowlist; canonical
hostnames are not proof of safe current DNS. No resolution occurs at registration.
Immediately before any future connection, enforce the full trusted resolver
snapshot/IP-pinning/TLS admission policy again. Registration never claims a
successful connection, read-only role or tenant-row boundary.

The separate [internal transport primitive](../architecture/postgres-transport.md)
implements fresh resolver admission and hostname-verified IP pinning, but is not
wired to this service or a runner. Registration does not invoke it.

Production integration still requires a reviewed KMS adapter, runner-only
unwrap identity, separate API/query processes, runner authorization,
pool invalidation and actual provider-failure/restore acceptance. Do not enable
customer-source onboarding on the strength of offline cryptographic tests.
