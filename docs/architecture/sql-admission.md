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

## Protected plan payload contract

`backend/app/services/metric_plan_payloads.py` serializes a current internal metric
plan without losing parameter types. Each parameter has an explicit tag and
canonical representation; Decimal exponent/scale, float hexadecimal value
(including signed zero), booleans/integers and date versus timezone-aware
datetime versus text survive JSON roundtrips. It reuses the admission binding
validator, preserves every observed source/credential/grant/column/catalog/
metric/approval pin, and rejects inconsistent calendars/revisions/SQL digests.
Statements still say `requires_execution_gates`. The contract caps complete
plaintext at 16,384 bytes, not just SQL text or per-parameter size.

Separate wrap/unwrap adapters use the existing envelope interfaces with a new
purpose domain binding tenant, owner, job, lease, plan ID, source, metric and
catalog versions, plus creation and expiry instants. Equivalent instants in
different offsets share AAD; naive/invalid intervals reject. Unwrap checks
canonical full JSON and context/payload identity; wrap revalidates even a
Pydantic `model_copy` result. Query/parameter/lease values are repr-hidden.
This is a codec/protection boundary, **not immutable database staging, a signed
execution capability, an SQL grammar check or current permission proof**.
`matches_current_plan` compares exact content only; a caller must independently
recompute the current plan and re-admit against trusted metadata before any
source operation. Expiry is authenticated here, not checked against a live
database clock. No API/worker/credential resolver is registered.

## Immutable owned SQL staging

`MetricPlanWriter` derives the plan from the owned protected candidate, rather
than accepting caller SQL or a fabricated payload. Migration25 stores one
encrypted envelope per live job with tenant/owner RLS and statement-level
immutability, exact source/catalog/metric/approval/query policy observations
and an authenticated expiry clipped to the captured lease/job and30 seconds.
Native INSERT guards independently check current lease/request/actor,
candidate/source/approved metric/catalog/credential/grant/column policy pins.
Historical model consent identifies the source but supplies no query permission;
model egress expiry is not source query expiry.

Writer metadata checks precede wrap and the row/audit commit precedes receipt
release. `MetricPlanReader` independently authorizes current owner/lease/expiry
and pins before unwrap, commits the read audit, recomputes the current candidate
plan and compares exact SQL/parameters/observations, then rechecks live pins
before returning. Ciphertext SELECT is not granted to the wrap-only writer.
Staging does not complete the job, sign an executable capability, record a
query effect, authorize a source call or satisfy source-enforced row isolation.
Expired/stale rows are retained as immutable evidence, not silently refreshed
or replayed. No default analytical API/worker dispatch is enabled.

## Conservative source-enforced RLS transaction

`postgres_row_scoped_transaction` implements one deliberately narrow source
shape: a nonprivileged direct login reader, SELECT-only noninherited PostgreSQL17
base table, forced and active RLS, non-null built-in UUID tenant column, and one
reader-only SELECT policy whose canonical predicate is exact fixed UUID equality.
Trusted operator configuration must explicitly provide the relation, reader,
policy, column and source tenant value. It rejects public/applicable extra
policies, session-dependent predicates, arbitrary functions/operators and
different tenant values rather than inferring an application's row filter.

Shared reader setup fixes repeatable-read/read-only, search path, lock/statement/
idle deadlines and role constraints. The relation lock and RLS observation
remain inside the ten-second context while caller SQL runs; the driver
connection is owned/closed by the caller. Observation outside that context is
historical metadata, not a signed/executable capability.
This validates the selected database predicate, **not the business mapping from
the QueryPilot organization to that source UUID**, source connection identity,
current control-plane plan/grants, cost approval or query/result budgets.
Those independent gates must be bound before live execution. No production
selection can originate from an arbitrary API/model payload, and this context
is not registered in the default API/worker.

## Bounded scoped query transport primitive

`read_postgres_scoped_query` requires an exactly re-admitted statement and
explicit trusted relation/scope on a supplied source connection. It holds the
RLS transaction/structural lock across non-ANALYZE EXPLAIN and server-cursor
SELECT. Review or hard estimates reject rather than becoming automatic approval.
The primitive uses driver parameters and fetches at most32 rows per batch under
the admitted row limit. Output columns must be at most32 unique ASCII identifiers.
Cells preserve typed scalar representations with existing binding bounds;
unsupported binary/UUID/nonfinite/unbounded values reject, not silently convert.
The complete result JSON, including columns/estimate/policy/status/type tags,
is capped at131,072 UTF-8 bytes. Any budget/shape failure rejects the whole
result; no partial answer or truncation-shaped success is returned.

This low-level transport is **not registered** or connected to source credentials.
An actual service must independently bind the business tenant mapping, current
owned job/plan/grants/catalog/credentials, immutable effect/approval/deadline
and cancellation/reconciliation before invoking it. Estimate disposition is
not approval; a passing RLS predicate is not organization-to-source mapping.
Returned rows require protected result persistence and evidence validation,
and do not complete an analytical job or prove a conclusion.

## Protected administrator source tenant mappings

`SourceMappingWriter.attest` is an internal, explicitly administrator-selected
mapping from the authenticated organization to an exact source UUID. It accepts
no model/API-inferred tenant value. Current catalog-read eligibility and column
policy must expose the selected relation and non-null `uuid` column, and the
caller must supply the exact current catalog and credential pins. This records
the administrator's business mapping; it does not inspect a source connection
or prove the native policy.

Migration26 persists immutable purpose-bound encrypted selections and separate
immutable revocations with forced organization RLS. Native INSERT guards require
a current enabled administrator, actor revisions and current source/catalog/
credential/grant/column-policy pins. Ciphertext AAD additionally binds creator,
mapping ID and creation instant. SQL metadata holds only the relation/column
names and pins, not the source UUID. Wrap-only roles get INSERT and selected
metadata SELECT; the independent resolver gets ciphertext SELECT and an
unwrap-capable provider. Both must insert audit. Neither role needs mapping
UPDATE, DELETE or TRUNCATE. Those operations reject even when granted.

`SourceMappingReader.resolve` uses independently current query eligibility and
query-visible catalog/column policy, not catalog-read permission. Unknown,
revoked, foreign, stale or invisible mappings reject before unwrap. Payload and
metadata must match exactly and read audit must commit before release. One
attestation per relation/catalog version prevents ambiguous replacement; after
revocation, an administrator must publish a fresh current catalog and reattest.

The returned selection remains an observation, not reusable query authority.
Dispatch must independently recheck the current mapping/revocation, exact
credential/plan/effect/approval/lease/cancellation gates and verify that selection
inside `postgres_row_scoped_transaction` on the pinned source reader connection.
No native mapping probe, connection factory, HTTP route or analytical worker
registration is enabled by this increment.

## Immutable selected-statement reservations

`QueryReservationWriter.reserve` takes only the verified identity, owned lease,
mapping ID and exact integer statement index. It decrypts/recomputes the current
owned staged plan, independently resolves the mapping and re-admits the selected
statement against that exact mapped relation. No caller supplies SQL, parameters,
source selectors or a tenant filter. A fresh owner-locked transaction rechecks
the live plan/current pins and immutable nonrevoked mapping before inserting an
audited reservation.

Migration27 adds one immutable slot per plan/index with forced tenant/owner RLS,
the exact job/lease and source/mapping FKs, current native insertion guards and
a10-second expiry clipped to plan/job/lease deadlines. Native admission limits
indices to0-5; the service and eventual dispatcher must also enforce the actual
decrypted plan's statement count. A reservation is intent only, not a successful
query, reusable execution token, cost approval or issued marker. SELECT requires
independent native source/RLS/credential/estimate/effect/deadline/cancellation
gates and durable observation. No query connection is opened here.

## Protected complete result contracts

`SourceResultEncryptor` validates complete canonical `SourceQueryResult` bytes,
typed cells/column alignment, exact SQL/row cap, within-policy bounded estimates
and the131,072-byte total limit before any key wrap. At most eight chunks use
the existing16KiB `CredentialEncryptor`; source credential limits are not widened.
Chunk AAD binds a unique encryption-bundle UUID, index/count/total plaintext
length and purpose-bound result context. Missing, duplicate, reordered or
cross-bundle chunks fail; neither partial results nor truncation are released.

Context binds exact organization/owner/job/lease/plan/query-effect/mapping/
source/catalog/credential/result IDs, SQL digest, row cap and UTC creation/expiry.
Equivalent timezone offsets preserve the instant; naive/nonpositive or over
one-hour retention intervals reject. Unwrap checks envelope bounds, every chunk,
actual complete length and canonical typed result again. Encryption authenticates
these supplied bindings; it does not establish their control-plane authority.
The caller still owes live issued-effect/owner/source gates and atomic encrypted
storage/read audit. This codec has no database persistence, API or worker binding.

## Irreversible plain-EXPLAIN probe intent

The internal `PostgresCredentials.from_plaintext` decoder accepts only the
existing canonical protected credential JSON and unchanged 16KiB bound. Strict
validation and byte-for-byte canonical comparison reject duplicate fields,
coercion and alternate encodings without leaking input in protection errors.
Decoding is not unwrap authorization or source authority. The internal
`SourceProbeCredentialResolver` independently enforces current issued marker,
lease, exact credential, protected statement admission and attested reader
identity. Migration29 records a one-time immutable resolution with current native
probe/reservation/source guards and committed audit before ephemeral secret
release. Duplicate release is denied before unwrap; secrets are not persisted.
No resolver or connection driver is registered. A future driver must recheck
current resolution/lease/pins/deadline immediately before DNS/TLS connection,
prove the actual source role and exact forced UUID policy in the read-only
transaction, perform only bounded plain EXPLAIN and durably reconcile failures.
Resolution is neither a connection nor SELECT/cost approval.

`probe_postgres_scoped_statement` is the corresponding supplied-connection
primitive: exact admission and relation scope, actual forced UUID source-policy
verification, then plain EXPLAIN only. It returns review/hard-rejected estimates
unchanged and never opens a SELECT result cursor. It is not registered and does
not itself prove current control-plane probe/resolution/deadline authority or
persist an observation. The future driver owes those gates and uncertainty
reconciliation before this can become an executable analytical workflow.

Protected probe estimates use a separate purpose-bound canonical16KiB envelope.
`SourceProbeEstimatePayload` reclassifies numeric evidence using the shared
native estimate classifier and rejects altered disposition/reasons. AAD binds
the exact owner, job/lease, plan/probe, source/mapping/catalog/credential,
observation identity, statement index, SQL digest and retention clocks.
This is a contract only: encryption cannot prove EXPLAIN ran, authorize a cost
override or replace current native ledger/driver checks.

Migration30 stages one immutable encrypted estimate per owned issued probe and
credential resolution. Native current-resolution/probe/reservation/source gates
clip the dispatch metadata to the original probe; separate encrypted retention
is at most one hour. `SourceProbeEstimateWriter` fixes the trusted cost policy and
derives the SQL digest from the protected statement, rechecks current authority
after wrapping and commits audit with the row. Duplicate staging requires no new
unwrap. Staged ciphertext is not selected by the writer.
Staging explicitly does not certify caller-supplied estimates as observed driver
evidence or cost/SELECT approval. A trusted bounded connection driver, current
source-policy proof, durable uncertainty handling and separate cost/SELECT gates
remain necessary; no default driver or staged-estimate reader is registered.

The unregistered `SourceProbeEstimateReader` independently checks current owned
job/lease/source/catalog/credential/column-policy/metric authority, exact active
mapping and retention before protected reads. It re-admits the current protected
statement, compares its SQL digest, unwraps the exact contextual estimate and
rechecks current authority/retention before audited commit and return.
Key unwrap runs outside control-database transactions so concurrent revocation
can commit; the final authority/context check and read audit remain atomic.
Its hidden-payload receipt remains unverified driver evidence. Reading retained
staging does not revive the ten-second dispatch window or authorize SELECT.

`SourceProbeEffectLedger.mark_issued` takes an owned reservation ID, never SQL,
source selectors or a caller-declared successful estimate. It checks live current
authority before key unwrap, independently reads/recomputes the protected plan
and exact mapping, re-admits the selected statement and rechecks authority in the
final audited transaction. Migration28 admits only the exact reservation's
owner/job/lease/plan/source/mapping/index with no extended expiry. The native
current-source guard is shared with reservations; forced owner/tenant RLS,
one-to-one reservation FK/primary key and immutable mutation triggers prevent
replay or rewriting.

An issued marker is `issued_unknown`, not an observed connection/EXPLAIN/SELECT
or job completion. It precedes any future external source probe and cannot be
substituted for SELECT issuance or cost approval. A later dispatch boundary must
recheck current marker/lease/source/mapping/credentials before connecting, preserve
uncertainty after issuance failures, record the actual bounded probe observation
and obtain independent SELECT gates. No external source call or default binding
is added by this ledger.

The unregistered `SourceProbeDriver.run` consumes exact one-time credential
resolution, reconstructs the current protected admission and checks the same
owned live probe/source/mapping pins before DNS, before TLS handshake and before
scoped plain EXPLAIN. No tenant lock is held across external connection or probe.
The original remaining dispatch window bounds the complete attempt and does not
extend for key operations or transport.

Migration31 binds a separate immutable trusted-driver observation to the exact
encrypted estimate and current probe/resolution/reservation/source authority.
Only successful encrypted staging followed by audited observation commit yields
its receipt. Caller-staged estimates are still insufficient; observation INSERT
belongs only to a trusted driver process. A crash or failed commit can leave
staging without verified driver evidence; the irreversible issuance/resolution
remains uncertain and must not be retried blindly. This is not cost approval,
SELECT issuance, durable analytical results, reconciliation or job completion.

The unregistered `SourceProbeCostReader` requires an exact owned immutable driver
observation before unwrapping staged estimates. It binds all observation/estimate
pins, uses the current-authority retained reader, requires the trusted current
cost policy and rechecks context/authority/retention before audited return.
Within-policy estimates still require separate SELECT issuance; review requires
explicit durable cost approval; hard rejection remains rejected. This assessment
does not approve costs or dispatch SQL and cannot renew the expired probe window.

Migration32 and the unregistered `SourceCostAuthorizationWriter` bind a separate
immutable cost authorization to the current owned driver/estimate, exact expected
SQL/EXPLAIN hashes and ciphertext SHA-256. Hard rejection never authorizes.
Review requires explicit current owner-administrator consent; delegated
cross-owner review is not implemented. The at-most-one-minute authorization
expires no later than the live job/lease/plan/retention and cannot revive probe
dispatch. Current authority is rechecked after protected cost read, with INSERT
and audit atomic before receipt. Cost-process INSERT privileges are not granted
to tenant/API actors. A cost authorization is still not a SELECT-issued effect.

Migration33 and the unregistered `SourceSelectEffectLedger` add a separate
at-most-once immutable SELECT intent per cost authorization. Current verified
cost evidence must still match the authorized mode and SQL/EXPLAIN hashes.
The ledger independently re-admits the protected statement against its active
mapping and derives the row cap, then rechecks current authority and commits
INSERT/audit atomically. Native guards require exact current cost, encrypted
estimate and source pins, forced owner/tenant RLS, a 1-1,000 row cap and an
at-most-ten-second dispatch window clipped to cost and live job/lease/plan.

The intent is `issued_unknown`, not source execution or job completion.
Issuance unwraps no source credential and adds no connection/SELECT or default
binding. The separate one-time SELECT credential resolver and a future bounded
driver must recheck current authority before DNS/TLS/SELECT and fresh source
cost/role/forced-policy conditions; the consumed probe credential cannot be
reused. Failed or uncertain effects must not cause automatic redispatch.

Migration34 and the unregistered `SourceSelectCredentialResolver` now provide
that separate one-time ephemeral credential release. Current owned SELECT/cost
authority, current trusted cost disposition, protected SQL admission, exact row
cap/mapping/credential version and allowed endpoint precede source key unwrap.
The unwrap occurs outside control-database transactions and is bounded by five
seconds and the remaining original SELECT window. Revocation can therefore
commit during key operations; final current authority/policy/endpoint/pin checks
and immutable resolution INSERT/audit precede receipt release. The reader role
must exactly match the forced UUID scope. Secrets and row scope are not in repr.

Resolution cannot renew SELECT issuance or reuse/reset the consumed probe
resolution. No connection, scoped query driver, analytical SELECT, observed
result or default binding is introduced. A failed audited resolution returns no
credential receipt; the already-issued SELECT intent remains uncertain and is
not grounds for automatic source redispatch.

`SourceResultEncryptor`/`SourceResultDecryptor` provide only bounded typed result
encoding, not source observation or persistence. A separate result AAD domain
extends the existing eleven-ID execution/SQL/retention context with exact issued
row cap, cost mode and fresh EXPLAIN hash. Canonical cell encodings, matching
columns/widths, consistent cost classification and complete 128-KiB plaintext
bounds are mandatory; hard-rejected or unapproved-review results deny.
Existing credential envelopes remain capped at 16 KiB and cannot decrypt large
result envelopes or substitute their authenticated domains.

The context's probe ID is also the cost/SELECT ID under the current one-to-one
ledger; the observation ID identifies the future exact result record. A future
staging writer/driver observation and current-authority result reader must
reconstruct these pins from durable records, never caller approval claims.
No result storage, source dispatch, analytical API or job finalization is added
by the codec.

Migration35 and the unregistered `SourceResultWriter` now stage one encrypted
typed result per current exact SELECT credential resolution. Current
cost/driver/estimate/source authority, protected plan/mapping admission and exact
SQL/row-cap pins precede result encryption. Fresh total cost, maximum node rows
and row-volume estimate cannot increase beyond the approved observation.
Original and fresh EXPLAIN hashes remain distinct; encrypted result AAD binds
the fresh hash and cost mode.

Key wrap occurs outside database transactions and is bounded by five seconds
and the remaining SELECT window. Final current authority/policy/context checks,
INSERT and stage audit precede `staged_unverified` receipt release. Native
guards preserve original dispatch expiry while separately limiting encrypted
retention to one hour and frame/cipher sizes. Writer grants need only
ID/organization/owner metadata SELECT and result INSERT, not result ciphertext
read. They still require the existing protected cost/plan readers.

Caller-staged results cannot prove source execution. No connection, SELECT,
trusted driver observation, current-authority result reader, analytical API or
job finalization is introduced. A failed audited stage yields no receipt and
cannot authorize automatic redispatch of the already-consumed SELECT capability.
