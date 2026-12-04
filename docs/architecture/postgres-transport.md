# PostgreSQL source transport boundary

`backend/app/connectors/postgres_transport.py` is an internal connection primitive,
not source onboarding or analytical execution. No HTTP route, worker task or
credential-decryption path invokes it. Sources remain unverified.

`postgres_source_transport` checks the operator's exact endpoint allowlist before
performing DNS. Each invocation requests a fresh OS resolver snapshot with a
three-second deadline. Existing admission rejects the entire snapshot if any
answer is disallowed, or if the set is empty or exceeds sixteen answers. There
is no cross-request DNS/admission cache.

The private driver primitive supplies the approved hostname and a single admitted
`hostaddr` separately to libpq: the socket uses that exact IP while `verify-full`
checks the certificate against the original hostname. It never falls back to a
new resolution or another address after a connection failure. The CA file is an
explicit operator-supplied absolute path, not a request option. It requires
TLS 1.2+, SCRAM-SHA-256 and TLS channel binding; GSS encryption, TLS compression
and implicit client-certificate selection are disabled. The locked binary
psycopg/libpq dependency supports these options. There is no arbitrary DSN,
driver-option mapping, service profile or source-controlled trust path.
Any ambient `PG*` environment configuration makes the primitive fail closed
before the driver is invoked; use a clean, dedicated runner environment.
An empty libpq `service` option is not a disable switch (it requests an
empty-named profile), so it is deliberately not supplied.

The connect phase has an eight-second outer deadline and a five-second libpq
timeout. Options explicitly request read-only transaction defaults, a five-second
statement/idle-in-transaction deadline, a one-second lock deadline and
`pg_catalog` search path. Successful connections close on context exit, including
caller failure; connection failures return a sanitized error and are not retried.

**These settings do not prove a least-privilege role or row isolation.** A role
may override transaction defaults or possess unsafe functions/object access.
The future restricted runner still needs live authorization, source-enforced
tenant isolation, privilege/object verification, a trusted atomic catalog,
immutable execution artifacts and independent query/cost/result/cancellation
gates. It must not pass arbitrary SQL to this transport. Process/IAM separation,
egress firewalling, pooling, supported-server admission and operational CA
rotation remain unimplemented.

## Evidence boundary

Offline tests cover pre-DNS denial, fresh/mixed DNS snapshots, sanitized failures,
pin/hostname separation, explicit TLS/auth parameters, no connection retries and
cleanup on caller error. Existing address-policy cases cover private/platform
addresses and answer bounds.

CI provisions a one-day synthetic certificate on its disposable PostgreSQL
service. The integration case calls only the private driver primitive against
loopback to exercise real libpq TLS, hostname mismatch, untrusted roots,
read-only defaults and cleanup, including rejection of hostile `PG*` environment
defaults before connecting in a clean environment.
This **does not** weaken production loopback admission or claim an approved
customer-source connection. Actual acceptance is recorded in the implementation
tracker only after the run is observed.

The corrected real TLS case and all other jobs passed in
[run 47407816056](https://github.com/om306316/QueryPilot/actions/runs/47407816056).
This verifies the internal primitive, not a runtime source connector.
