# Foundation deployment limits

This milestone supplies a **local development** Compose stack. Production
deployment is not supported or certified. Only platform/health endpoints and
internal smoke jobs are enabled by default; source execution is disabled.
An opt-in [development authentication adapter](local-auth.md) is being verified;
it requires a restricted API role and cannot be enabled in production.

The user-selected cloud-development path is a Codespaces devcontainer with
PostgreSQL/Redis Compose sidecars, plus push-time GitHub Actions.
[Actual Phase 1 Actions acceptance](https://github.com/om306316/QueryPilot/actions/runs/47327908856)
passed, including real PostgreSQL/Redis and full Compose boot. No Codespace has
been created. Configuration lives in
[the devcontainer](../../.devcontainer/devcontainer.json); operational commands
and cost/privacy precautions are in the [README](../../README.md).

The cloud development database uses a clearly labeled synthetic password on an
internal Compose network with no published database/broker ports. Do not reuse
that password or owner role for real data. Forwarded frontend/API ports must stay
private because authentication is not implemented. Stop idle Codespaces and avoid
unnecessary always-on cloud services; billing and quota decisions remain with
the account owner.

## Local topology

Nginx serves the built React app and proxies API/readiness requests to FastAPI.
The migration container runs before API/workers. PostgreSQL persists system jobs
and the transactional outbox; Redis persists broker data with AOF; a separate relay
publishes outbox records and a worker handles internal idempotent smoke jobs.

There is no query-runner deployment because there is no query execution feature.
Do not create a privileged placeholder runner just to match the future diagram.
Health/readiness do not claim that a worker is alive: use the real worker smoke
check for end-to-end delivery. It passed in the linked acceptance run.
Docker remains unavailable on the local Windows host.

## Current safeguards

Ports are loopback-bound. Application containers use non-root users and
`no-new-privileges`. Source files, not a live worktree, are copied into images.
Nginx uses an explicit CSP with a hash for the early theme script; a test checks
the hash. Access logs omit raw request URLs. The API sets correlation IDs and
no-store responses and hides OpenAPI in production mode. Public errors do not
echo input bodies, SQL or database errors.

The database role in Compose is intentionally a local owner; it is **not** the
future runtime role. The Phase 2 migration adds forced RLS to tenant tables, but
the Compose owner role bypasses it. Security tests explicitly use a non-owner,
non-BYPASSRLS role. Runtime role provisioning and authenticated tenant API wiring
remain prerequisites; table policies alone do not complete tenant isolation.
The restricted-role tenant suite passed the
[tenant acceptance run](https://github.com/om306316/QueryPilot/actions/runs/47330006091).
Internal password/session primitives do not enable public login. The new
development credential/cookie/CSRF/abuse-control adapter is opt-in and passed its
[database HTTP gate](https://github.com/om306316/QueryPilot/actions/runs/47334194471).
The [actual connected browser gate](https://github.com/om306316/QueryPilot/actions/runs/47336104867)
passed registration/session/renewal/logout/login under a non-owner API role.
Transactional auth audit and scoped API previews also passed
[PostgreSQL acceptance](https://github.com/om306316/QueryPilot/actions/runs/47338065704).
Session bootstrap
tables are global and require a narrowly privileged authentication runtime role;
never expose them through tenant CRUD or general worker repositories.
Do not expose Compose to the internet or connect a customer database.

## Release prerequisites still outstanding

Separate migration/runtime/dispatcher/import/source-runner identities; FORCE
RLS/composite tenant ownership; authentication, CSRF, account recovery and abuse
controls; credential encryption/key management; source network policy and TLS;
SQL safety/cancellation; end-to-end telemetry without secrets; secret and
dependency scans; pinned/verified image provenance; encrypted backup/restore
drills; retention and data residency; failover/reconciliation; load testing and
incident runbooks.

Images currently track major/stable tags and need release digest pinning after
actual image validation. The Python package build backend must also be pinned in
the production build toolchain. Do not describe hash-pinned application
dependencies alone as a reproducible or fully secured image.

## Failure behavior and diagnosis

`/health/live` means the API process responds. `/health/ready` checks migration
tables and PostgreSQL/Redis connectivity within bounded deadlines; it returns
503 rather than assuming readiness when a dependency is down. Error logs identify
the dependency and safe exception class, not connection strings.

If Redis is unavailable before outbox publication, committed events remain
unpublished and the relay retries later. Duplicate deliveries do not change a
completed smoke job. A broker crash losing an acknowledged message is not yet
automatically reconciled. This milestone must not be used for external effects
or analytical query execution.

On shutdown, the API closes its pool and Redis client. There are no customer
queries to cancel. Future graceful query cancellation requires the real-engine
tests described in the security model.
