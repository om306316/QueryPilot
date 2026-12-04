# Development-only local authentication

The local identity adapter exposes registration, login, current identity,
refresh and logout under `/api/v1/auth`. It is **disabled by default** and
configuration rejects enabling it in production. Verification, recovery,
invitation workflows and production authentication review remain incomplete.
Use synthetic accounts only, on loopback or private forwarded ports.

## Database identity

Run migrations with the existing migration owner first. Authentication startup
rejects superusers, BYPASSRLS, CREATEROLE, CREATEDB and accounts that own or can
assume an owner role for public application tables. Do not solve a startup
failure by disabling the guard or granting the API owner privileges.

For a dedicated local Compose database, connect as the migration owner:

```powershell
docker compose exec postgres psql -U querypilot -d querypilot
```

In psql, create a separate development API role. `\password` prompts without
putting a password in SQL history. These statements deliberately fail if a role
already exists; inspect existing grants instead of blindly replacing a role.

```sql
CREATE ROLE querypilot_api LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
\password querypilot_api
GRANT CONNECT ON DATABASE querypilot TO querypilot_api;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO querypilot_api;
GRANT SELECT ON alembic_version, system_jobs, outbox_events, users TO querypilot_api;
GRANT INSERT ON users TO querypilot_api;
GRANT SELECT, INSERT ON local_credentials, organizations, memberships, audit_events TO querypilot_api;
GRANT SELECT, INSERT, UPDATE ON auth_sessions, session_tokens TO querypilot_api;
GRANT UPDATE (name) ON organizations TO querypilot_api;
GRANT UPDATE (role, enabled, revision) ON memberships TO querypilot_api;
GRANT UPDATE (auth_revision) ON users TO querypilot_api;
GRANT UPDATE (password_hash, changed_at) ON local_credentials TO querypilot_api;
GRANT SELECT, INSERT ON api_keys TO querypilot_api;
GRANT UPDATE (digest, revision, user_revision, revoked_at) ON api_keys TO querypilot_api;
```

Set `QUERYPILOT_RUNTIME_DATABASE_URL` in the local `.env` to a
`postgresql+asyncpg` URL using this API role and its URL-encoded password.
Leave `QUERYPILOT_DATABASE_URL` on the owner for migrations/internal smoke
workers. Set `QUERYPILOT_LOCAL_AUTH_ENABLED=true` and set
`QUERYPILOT_AUTH_ORIGIN` to the browser's exact origin, without a trailing slash.
For local Compose this is `http://localhost:8080`. Restart the backend:

```powershell
docker compose up --build --wait --wait-timeout 240
```

Host-side uvicorn commands do not interpret the Compose-specific runtime URL
override: explicitly set `QUERYPILOT_DATABASE_URL` to the API URL in that
process's environment. Keep proxy-header interpretation disabled unless an
ingress-specific trusted-proxy policy has been implemented.

## HTTP contract

First request `GET /api/v1/auth/csrf`, retaining its HttpOnly cookie and the
returned `data.csrf_token` in memory. Every mutation requires the configured
`Origin` and an `X-CSRF-Token` header matching that cookie.

`POST /register` accepts `email`, `password` and `organization_name`; it
atomically creates a global identity, Argon2id credential, organization, admin
membership and session. Email identity is normalized and case-insensitive.
Passwords are never trimmed or normalized. Duplicate registration returns 409
in this explicitly development-only flow.

`POST /login` accepts `email`, `password` and `organization_id`. The organization
is a selector, not trusted identity: current membership and user revision must
match. Unknown accounts, wrong passwords, disabled users and another tenant's
organization all return the same generic 401. The selected organization UUID is
returned during registration and `/me`; organization switching is not implemented.

`GET /me` returns user/organization IDs, current role and organization name.
`POST /refresh` rotates the HttpOnly tokens. A replay revokes the family, even
when two refreshes race. Clients must serialize refresh and must not
automatically retry a refresh whose outcome is unknown. `POST /logout` revokes
the current family and clears access/refresh/CSRF cookies; obtain a new CSRF
token before another mutation.

`POST /logout-all` additionally requires a currently valid access cookie and
revokes the signed-in user's sessions in every organization. It accepts no
target-user selector. Revision invalidation, family revocation and one
`auth.sessions.revoked` event in the requesting organization commit atomically.
The event targets the user's UUID and represents the global self-service
action, not delegated administration. A fresh password login is required
afterward; stale adapters/identities cannot issue new valid sessions. The
account page exposes this as **Sign out all devices** and clears tenant caches
only after confirmed success. PostgreSQL acceptance passed 56 backend tests in
[the initial run](https://github.com/om306316/QueryPilot/actions/runs/47343973087);
the browser's ambiguous sign-out selector was corrected and the
[expanded gate passed](https://github.com/om306316/QueryPilot/actions/runs/47346191703).

`POST /password` accepts secret `current_password` and `new_password` fields
and requires a valid access cookie plus the mutation safeguards. The current
password must verify; the replacement follows the same 15-128-character,
Unicode-preserving policy. The hash comparison, password update, account-wide
invalidation and `auth.password.changed` audit commit together. Audit failure
rolls everything back; successful replacement clears cookies and requires
fresh login using the replacement. The account page exposes this explicitly
and never retries automatically. This is not a recovery/reset endpoint and
does not establish email ownership.
[Actual integration/browser acceptance](https://github.com/om306316/QueryPilot/actions/runs/47346191703)
passed 57 backend and 16 frontend tests, including wrong proof, invalid policy,
early/final audit failure rollback, all-device invalidation, old-password denial
and successful fresh login with the replacement.

Session bearer secrets never appear in JSON, logs or browser storage. HTTPS origins use
Secure, HttpOnly, SameSite=Strict `__Host-` cookies with path `/` and no Domain.
Only loopback development origins may use non-Secure cookies. Mutations are
throttled atomically in Redis by peer and, for registration/login, normalized
account. Limits are currently ten per minute; an unavailable limiter returns
503 rather than allowing authentication. Redis keys contain SHA-256 pseudonyms,
not plaintext IP/email values, and expire after a minute. Pseudonyms are not
anonymous data. Uvicorn ignores forwarded peer headers by default in the image;
without a reviewed ingress policy, proxied clients share the proxy's limit.

## Verification and remaining boundaries

Guard tests cover Origin/CSRF rejection, limiter failure, disabled defaults and
cookie-secret handling. Disposable PostgreSQL tests cover registration/login,
non-owner RLS, cross-tenant selectors, hash storage, revision changes, disabled
users and logout; a disposable Redis test races requests against the exact
threshold. Set `QUERYPILOT_TEST_REDIS_URL` explicitly to run the latter.

The [credential HTTP acceptance run](https://github.com/om306316/QueryPilot/actions/runs/47334194471)
passed all 46 backend tests, including actual PostgreSQL HTTP and atomic Redis
limits, migration/drift, worker delivery and Compose boot.

The `/account` screen now uses React Hook Form/Zod against real authentication
APIs, with disabled, pending, denied, unavailable and signed-in states. It reads
runtime availability from `/platform`, not a frontend feature-flag guess.
Browser secrets never enter localStorage/sessionStorage. Refresh is manual,
single-flight per tab and has no automatic retry.

The [actual Chromium Compose gate](https://github.com/om306316/QueryPilot/actions/runs/47336104867)
passed registration, HttpOnly cookie metadata, renewal, logout and login under
the restricted API role. The same run passed 46 backend and 8 frontend tests.

A subsequent increment adds transactional session action audit and
`GET /api/v1/organizations/current`, `/current/members/preview` and
`/current/audit/recent` under `/api/v1/organizations`. Members/audit are admin-only
bounded previews of at most 25 records with an explicit `has_more`, not full
pagination or member management. Request tenant headers are ignored; identity
comes from the current cookie and is reauthorized in the tenant transaction.
The [actual audit/organization gate](https://github.com/om306316/QueryPilot/actions/runs/47338065704)
passed all 47 backend tests and the existing Chromium account flow. Audit
insertion failures roll back session issuance; live viewer/admin changes and
ignored tenant headers were exercised against PostgreSQL.

The connected `/organization` page adds current organization, admin-only member
and audit previews, explicit permission/transport failures and bounded-history
warnings. Tenant query caches are cancelled and removed on identity transitions.
Its [extended browser audit-view gate](https://github.com/om306316/QueryPilot/actions/runs/47339433247)
passed with 47 backend and 11 frontend tests.

Admin access editing now uses
`PATCH /api/v1/organizations/current/members/{membership_id}` with `role`,
boolean `enabled` and integer `expected_revision` from the member preview.
The same Origin/CSRF/rate-limit contract applies. Cross-tenant/unauthorized
targets return 403 without existence details; stale revisions and last-active-admin
removal return 409. No changes are automatically retried. Disabling access revokes
that member's sessions only in the current organization; reenabling requires
fresh login. Successful membership changes and revocations are atomically audited.
All membership writers and session issuance serialize on the organization row
before reauthorization; future invitation/admin writers must preserve this order.
The name-column UPDATE grant permits this row lock, not arbitrary owner access.
[Membership mutation acceptance](https://github.com/om306316/QueryPilot/actions/runs/47341620845)
passed all jobs, 54 backend tests, 13 frontend tests and Chromium last-admin
rejection. PostgreSQL also verified successful mutations, revision/tenant
boundaries, scoped revocation, issue/disable races and audit-failure rollback.

Password reset/verification,
automated session cleanup scheduling, invitations, production runtime-role automation and
production abuse/ingress policy remain separate work.

## Scoped API keys

With the development adapter enabled, current administrators can use
`POST /api/v1/api-keys` with a descriptive `name`, nonempty `scopes` and optional
integer `lifetime_days` (1-90, default 30). Supported scopes are
`organization.read`, `members.read` and `audit.read`. Their authority always
intersects the creator's current role; an administrator cannot bypass a key's
scope ceiling. No source, query, membership-write or key-management scope exists.
Inventory is bounded to 100 unrevoked, unexpired credentials per organization.

Creation returns `data.key` metadata and `data.secret` **once**. Only a SHA-256
digest is stored; treat the full secret as a password. Keep it in an approved
secret manager, never logs, URLs, frontend caches or browser storage.
`GET /api/v1/api-keys` returns metadata only. The inventory excludes revoked
and expired keys, but inclusion does not guarantee usability: live creator
membership, role, enabled state and user revision must still authorize access.
The administrator organization page provides 30-day, single-read-scope issuance,
metadata refresh, rotation and revocation. Multi-scope/custom-expiry issuance
remains API-only. Issued secrets bypass all query/mutation caches and are held
only in the disclosure component until dismissed, replaced or unmounted.

Send the secret as `Authorization: Bearer <secret>` without an access cookie
on supported organization read endpoints. The token's organization/key IDs
are untrusted lookup selectors; the digest and live creator/key state must
match before tenant access is authorized. Mixed bearer/access-cookie requests
are rejected, not silently prioritized. Key authentication cannot mint an
unrestricted session or invoke global self-revocation.

`POST /api/v1/api-keys/{id}/rotate` requires the observed `expected_revision`,
the original creator membership and a current administrator session. It returns
a replacement once, preserves expiry and invalidates the old token immediately.
Stale revisions return 409. `DELETE /api/v1/api-keys/{id}` allows a current
administrator to revoke a same-organization key, idempotently. All management
mutations require the existing Origin/CSRF/rate-limit protections and commit
their audit event atomically with the credential change.

Disabling a membership permanently revokes its keys only in that organization;
reenabling does not revive them. **Sign out all devices and password replacement
also invalidate that user's API keys in every organization** through the global
revision. After fresh login, an eligible original administrator can explicitly
rotate an unrevoked, unexpired key to issue a fresh secret. Cached verified key
identities are rechecked against current key revision, revocation and expiry in
each tenant authorization transaction.

## Expired-session maintenance

Optional synthetic source credential management has its own default-off gate,
key injection, exact endpoint allowlist and additional restricted writer grants.
Follow [source credential setup](source-credentials.md) before enabling it.
It does not enable source connections or analytical queries.

Use the control-plane maintenance identity, never an API or customer-source
connection, to run:

```powershell
uv run --no-sync python -m infrastructure.scripts.prune_sessions --batch-size 250 --max-batches 10
```

The command reads `QUERYPILOT_DATABASE_URL` through the existing configuration.
It deletes only families whose absolute expiry has passed, cascades their
token digests and prints only a removed-family count. Unexpired families retain
all consumed refresh digests, including revoked families, so replay detection
is not weakened. Audit events and actor memberships are never pruned here.
Each transaction takes at most 1,000 families, skips locked rows and uses a
30-second statement deadline; the command takes at most 100 batches. Cascaded token
work is bounded by the SQL deadline, not a separately measured token-row cap.
An expiry/ID index supports selection. Concurrent sweepers may leave locked
expired families for a later invocation; a zero count is not a completeness
guarantee. No scheduler is installed and production retention requirements
remain an operator decision.
[Actual maintenance acceptance](https://github.com/om306316/QueryPilot/actions/runs/47342669052)
passed 55 backend tests, migration/drift, replay/audit preservation, skip-locked
bounded deletion and the CLI invocation, plus the existing Chromium gate.
