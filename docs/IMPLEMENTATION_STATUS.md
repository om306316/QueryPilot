# QueryPilot implementation status

Updated: 2026-12-05

## Status policy

The user has redirected the remaining work to a complete resume/showcase MVP,
not a production-ready deployment. Further production-hardening ledgers are
paused. Preserve the verified foundations, prioritize a synthetic end-to-end
question/SQL/evidence/chart demo, and state its limits without implying live
customer integrations, general-purpose LLM analysis or production readiness.

## Resume/showcase MVP: accepted

The bounded-timeout follow-up `b28e015f64f471acb3f97ca8f1c7d3ed1f6dc737`
passed [Actions 47574656665](https://github.com/om306316/QueryPilot/actions/runs/47574656665):
all three jobs succeeded, 1,641 backend/AI cases passed in 810.37 seconds,
51 frontend cases passed and all four Chromium cases passed (three initial
flows plus one enabled metadata flow). Migration/drift, pruning, Redis-worker
verification, generated contracts and dependency audits also passed.

A small post-acceptance demo-only normalization correction ensures an explicit
`net revenue` phrase still overrides the default when it contains repeated
spaces or a newline. All 23 focused actual-SQL showcase cases, Ruff/format and
mypy across 177 source files passed locally after that correction;
the native run above covers the complete preceding implementation. No live
source, model, database privilege or migration behavior changed.

Showcase implementation `8226c6fecb83fe61bed68b009bcd2a6051a2d7b5` passed
the frontend and containers jobs in
[Actions 47573019797](https://github.com/om306316/QueryPilot/actions/runs/47573019797),
including full Compose boot and the actual Chromium showcase. All 1,641
backend/AI cases passed in 859.90 seconds, with migration/drift and static checks
also successful. The overall run was cancelled by the old 15-minute backend
job limit immediately after the pytest summary; pruning, worker, backend
OpenAPI and dependency-audit tail checks were not run. A bounded 20-minute
backend timeout addresses this observed CI budget mismatch, not an application
defect. Full acceptance of that follow-up passed above.

The root analyst screen now connects supported questions to actual curated
SQLite SELECTs over the existing immutable commerce-v1 synthetic fixture.
Six question families cover captured/net revenue comparison and trends,
regional revenue, refunds, customer counts and product units. The API returns
the executed SQL, bound dates, exact-cent rows, source hash and explicit limits.
Recharts renders those rows; Markdown reports and CSV exports preserve evidence.
Unsupported phrasing, dates/filters, forecasts, custom SQL and private details
return clarification without opening an execution database.

`backend.app.showcase:app` is a standalone synthetic-only entrypoint requiring
no PostgreSQL, Redis, model API key or source setup. It does not register the
platform/admin/source APIs or fake their readiness. The full platform can enable
the same demo router through development-only `QUERYPILOT_SHOWCASE_ENABLED`;
its default remains false and production rejects activation. SQLite is a
demo-only setup simplification, not a replacement for the PostgreSQL platform.
The `/engineering` screen and existing protected foundations remain intact.

Local acceptance passed 986 backend/AI cases (655 native PostgreSQL cases
correctly skipped), Ruff/format and mypy across 177 source files; all 51 frontend
cases, lint, TypeScript build and runtime dependency audit passed. A real Chromium
browser against the standalone API and Vite loopback proxy passed question,
15% captured decline, regional evidence, bar/line charts, actual report/CSV
download contents and unsupported-question clarification. Generated API types
are current. Actual Compose, native PostgreSQL and all CI tail checks passed as
recorded above. This is a demonstrable synthetic showcase, not a general-purpose
LLM analyst or production/customer-data release.

All planned phases and Phase 0 defaults were approved on 2026-12-04.
**Phase 1's integration gate and Phase 2's current identity/admin slice passed
actual GitHub Actions. Phase 2 remains incomplete.** Independent Phase 3
credential/network foundations, gated development source management and a narrow
offline Phase 4 SQL gate have started; live connectors and SQL execution are not
enabled. There are no benchmark
runs, customer data or production measurements. The README now documents actual
foundation setup and limitations.

Per feature, record actual changed files, tests added, exact checks executed,
known issues and next action as implementation proceeds. A feature becomes
Implemented only when its required outcome is persistent and verified; distinguish
Partially implemented and Mocked explicitly if either applies. A fake provider in
tests never counts as a working live provider.

## Encrypted SELECT result staging: accepted; further hardening paused

Implementation `7da232c920813bf9d360bc692d51ede2642691c8` passed
[Actions 47569922002](https://github.com/om306316/QueryPilot/actions/runs/47569922002):
1,620 backend/AI cases, 47 frontend cases, all three Chromium cases, all
backend/frontend/containers jobs, migration/drift and Redis-worker verification.
All twenty staging cases passed. This finishes the batch already in flight
before the user-directed showcase pivot; it is not production-readiness evidence.

Migration35 and `models/source_results.py` add one immutable encrypted result
per exact SELECT credential resolution. Native guards require current exact
SELECT/credential/cost/driver/estimate/source pins and original dispatch expiry.
Retention is separately bounded to one hour; typed frame metadata has exact
issued row cap, row count between zero and that cap, 1-32 columns and at most
131,088 ciphertext bytes.
The approved EXPLAIN hash and fresh result EXPLAIN hash are distinct fields.

The unregistered `services/source_results.py` requires current resolved SELECT
authority before result encryption, reads current verified cost evidence and
rejects increases in total cost, maximum node rows or row-volume estimate.
It independently re-admits the current protected plan/mapping and checks SQL
digest/row cap. Result key wrap runs outside database transactions, bounded by
five seconds and the remaining original dispatch window. Final current
authority/context/policy and INSERT/audit commit together before a
`staged_unverified` receipt. No source credential unwrap, connection, SELECT,
trusted execution observation, job completion or API/worker registration occurs.

Twenty new native cases cover within/explicit-review encrypted storage and
privileged typed readback, ciphertext-blind writer grants, duplicate denial
before wrap, missing/foreign/cancelled/revoked/expired authority, three fresh
cost-growth bounds, revocation during wrap, immediate/deferred audit rollback,
immutable mutation, native frame/retention/cipher caps and exact tenant/owner
metadata RLS. Dependent mutation fixtures include the new FK child without
changing their original assertions or granting result ciphertext SELECT.
Local regression: 965 passed, 655 native skips; Ruff/format and mypy 174 pass.
Actual migration/drift and PostgreSQL acceptance passed above.
Staging is not sufficient evidence for SELECT success; a separate trusted
driver observation and current-authority result read remain required.

## Protected bounded typed result codec: accepted

Implementation `2e039b02597b7c6fc1b6812c78e1c1f606249a72` passed
[Actions 47568088623](https://github.com/om306316/QueryPilot/actions/runs/47568088623):
1,600 backend/AI cases, 47 frontend cases, all three Chromium cases and all
backend/frontend/containers jobs, migration/drift and Redis-worker verification.
All twenty result-codec cases and existing native envelope users passed.
`main` was independently verified unchanged at
`0101047b3f516c4a525c9c9efb64d3b1c8ad317d`.

`security/source_results.py` adds a domain-separated envelope codec for the
existing typed `SourceQueryResult`. It authenticates all eleven execution UUIDs,
statement/SQL digest and retention clocks through the shared observation context,
plus exact row budget, cost mode and fresh EXPLAIN digest. The one-to-one
cost/probe/SELECT identifier remains bound; the result domain cannot be
substituted for probe/credential ciphertext.

The codec requires canonical typed cells with exact column names/widths,
1-32 unique safe columns, at most the issued 1-1,000 rows, internally consistent
cost classification and at most 131,072 complete plaintext bytes. Hard-rejected
results and review results without explicit-review mode deny. Encryption alone
does not prove a trusted source call or grant approval; durable staging,
trusted driver observation, current-authority reads and analytical dispatch
are still absent.

The existing envelope algorithm is extracted into bounded bases in
`connectors/credentials.py`; the credential classes keep their original
constructors and fixed 16,384-byte ceiling, unchanged wrapped-key/version/nonce
checks, authenticated key metadata and AES-GCM behavior. Only the result
wrappers select the larger 131,072-byte bound. No dependency, migration,
runtime activation or production KMS is introduced.

Twenty focused offline cases cover typed within/review readback, hidden rows,
equivalent retention timezone clocks, exact 128-KiB acceptance and one-byte
overshoot, unchanged credential encryption/decryption ceiling, result-domain
and context tampering, malformed cells/shape/classification, hard/unapproved
review denial, noncanonical authenticated JSON, ciphertext corruption and
invalid generic budgets. Actual cryptographic readback passes locally; cloud
regression of the shared envelope implementation passed above.
Full local gates: 965 passed, 635 native skips; Ruff/format, mypy 172,
OpenAPI export and diff checks passed. No native skip is counted as a pass.

## One-time SELECT credential release: accepted

Corrected implementation `d0aade8aff0f99cb6d3c8b2f373885213403e8e3` passed
[Actions 47566178299](https://github.com/om306316/QueryPilot/actions/runs/47566178299):
1,580 backend/AI cases, 47 frontend cases, all three Chromium cases, all
backend/frontend/containers jobs, migration/drift, pruning, dependency audits
and Redis-worker verification. All twenty-two SELECT credential cases passed.
This accepts ephemeral release, not analytical source dispatch or completion.

Migration34 and `models/source_select_credentials.py` add one immutable exact
tenant/owner SELECT credential resolution per issued intent. Native guards bind
all SELECT/cost/driver/estimate/source pins, SQL/EXPLAIN/envelope hashes and the
exact issued row budget; resolution cannot extend the issued dispatch window.
The consumed probe credential resolution is neither reused nor reset.

The unregistered `services/source_select_credentials.py` validates current
authority and current trusted cost policy, independently re-admits the protected
plan/mapping and copies only the exact source credential envelope. Source unwrap
runs outside control-database transactions, bounded by both five seconds and the
remaining SELECT window. Final authority, cost policy, source endpoint and
selection pins are rechecked before atomic resolution INSERT/audit and ephemeral
receipt release. Credential role must match the forced-scope reader, secrets and
row scope are hidden from repr, and duplicates deny before further key unwrap.
The existing cost selector is extracted without changing SELECT-issuance gates.
This adds no connection, EXPLAIN, analytical SELECT, job completion or default
API/worker registration.

Twenty-two new native cases cover separate within/explicit-review release,
one-time denial, missing/foreign/cancelled/revoked/expired/current-policy gates,
revocation and policy changes during unwrap, wrong reader, immediate/deferred
audit rollback, immutable mutation, exact native SELECT bindings and owner/tenant
RLS. Dependent mutation fixtures include the new FK child without relaxing their
original assertions or ciphertext privilege boundaries.
Local regression: 945 passed, 635 native cases skipped; Ruff/format, mypy 171,
OpenAPI export and diff checks passed. Actual native migration/drift and
PostgreSQL acceptance passed above; initial failures are retained below.

Initial [Actions 47563387716](https://github.com/om306316/QueryPilot/actions/runs/47563387716)
at `2dbf3e7a80ebb139971120f454f6ace687670ef3` passed migration/drift,
frontend and containers, with 1,578 backend/AI passes and two failures.
Both new policy-change fixtures used floats despite the trusted policy's strict
`Decimal` contract, so policy construction rejected before those assertions.
Only those fixture values are corrected to `Decimal`; production policy and
authority guards are unchanged. Corrected native acceptance is pending.

[Actions 47564904937](https://github.com/om306316/QueryPilot/actions/runs/47564904937)
at `3fd4cd716dd96c92b295c13b319b8fe96c3ab120` passed 1,579 backend/AI
cases and all frontend/container jobs, with one remaining new assertion failure.
The retained cost reader correctly classified a changed sealed policy as
`SourceProbeObservationProtectionError`, not ordinary access denial. The test
now expects that precise existing protection error for only the policy case;
all other denial assertions and the no-source-unwrap/no-resolution checks remain.
No production guard is changed. Final corrected native acceptance is pending.

## Separate immutable SELECT intent: accepted

Implementation `a1f8c08876700803facffa1a9475f65cfe702cef` passed
[Actions 47561532285](https://github.com/om306316/QueryPilot/actions/runs/47561532285):
1,558 backend/AI cases, 47 frontend cases, all three Chromium cases, all
backend/frontend/containers jobs, migration/drift and Redis-worker verification.
All twenty SELECT-intent cases passed. This accepts issuance, not source execution.

Migration33 and `models/source_select_effects.py` add one immutable tenant/owner
SELECT intent per cost authorization, with a separate at-most-ten-second dispatch
window. Native guards bind every cost/driver/estimate/source pin and ciphertext
hash, require current owned job/lease/plan/source/mapping authority and prevent
extension beyond the approved cost window. The row budget is 1-1,000.

The unregistered `services/source_select_effects.py` independently reads current
driver-backed cost evidence and protected plan/mapping, re-admits the exact SQL
and derives its row limit rather than accepting caller SQL or budgets. Unknown
cost modes and changed dispositions deny. Duplicate intent denies before
protected reads; final current-authority checks, INSERT and issuance audit commit
atomically. No source credential unwrap, connection, EXPLAIN, analytical SELECT,
job completion or default API/worker registration is added. The receipt remains
`issued_unknown`; a later separate credential/driver boundary is still required.

Twenty new native cases cover within/explicit-review issuance, duplicate denial
before unwrap, foreign/cancelled/revoked/unapproved/expired gates, mapping
revocation after independent read, immediate/deferred audit rollback, immutable
mutation guards, native cost/hash/deadline bindings, bounded rows and exact
tenant/owner RLS. Dependent native mutation fixtures include the new FK child
without broadening ciphertext access or weakening existing assertions.
Local regression: 945 passed, 613 native cases skipped; Ruff/format, mypy 169,
OpenAPI export and diff checks passed. Actual migration/drift and PostgreSQL
acceptance passed above.

## Bounded durable cost authorization: accepted

Implementation `4575753fe5a27411a0adae8fe89628e76bec44ed` passed
[Actions 47560103044](https://github.com/om306316/QueryPilot/actions/runs/47560103044):
1,538 backend/AI cases, 47 frontend cases, all three Chromium cases, all
backend/frontend/containers jobs, migration/drift and Redis-worker verification.
All twenty authorization cases passed, including hard rejection with consent
and current owner-administrator review.

Migration32 and `models/source_cost_authorizations.py` add one immutable
tenant/owner authorization per verified driver observation. Native guards bind
every driver/estimate/source pin and the encrypted estimate's SHA-256, require
current plan/job/lease/request/source/mapping authority and clip expiry to
current job/lease/plan/retention. Authorization has its own at-most-one-minute
window and does not revive the original probe dispatch.

`services/source_cost_authorizations.py` independently reads current verified
cost evidence, requires exact expected SQL/EXPLAIN hashes and rejects hard
rejection even with consent. Soft review requires an explicit Boolean consent
and current question-owner `sources.manage` authority; this slice does not allow
a different administrator to impersonate or approve another owner's question.
The native review guard additionally requires the current owner administrator.
Within-policy authorization remains distinct from SELECT issuance.

Duplicate authorization denies before protected reads. Current authority is
rechecked after cost read, then immutable INSERT and audit commit together before
receipt release. No key operation runs inside that final database transaction.
Authorization INSERT is a trusted cost-process privilege, not a tenant/API grant.
Default registration, SELECT effects and source execution remain absent.

Twenty native cases cover within/explicit-review authorization, hard/soft denial,
SQL/EXPLAIN consent pins, denial before unwrap, immediate/deferred audit rollback,
immutability, native encrypted-estimate binding, owner administrator requirement
and exact tenant/owner RLS. Dependent mutation fixtures include the new FK child
without weakening original assertions.
Full local gates: 945 passes, 593 native skips; Ruff/format, mypy 167,
OpenAPI export and diff checks passed. Actual migration/drift and native
acceptance passed above.

## Driver-backed cost assessment: accepted

Implementation `069e3ebc15159fdb9ce0c07ac0a25adaf13bd084` passed
[Actions 47558360291](https://github.com/om306316/QueryPilot/actions/runs/47558360291):
1,518 backend/AI cases, 47 frontend cases, all three Chromium cases, all
backend/frontend/containers jobs, migration/drift and Redis-worker verification.
All thirteen cost cases passed; review and hard rejection remained non-authorizing.

`services/source_probe_costs.py` requires an exact owned durable driver
observation matching every staged estimate pin before protected reads.
It uses the current-authority retained reader, pins the trusted current cost
policy, then rechecks current observation/context/retention before atomic
cost-read audit and return. Caller-staged estimates without driver observations
deny before unwrap. No tenant lock is held across protected key operations.

The result distinguishes within-estimate/requires-SELECT-issuance,
review/requires-explicit-cost-approval and hard rejection. It is an assessment,
not durable approval, SELECT authority, a renewed dispatch window or job
completion. Default registration remains absent; review and hard rejection
cannot turn into automatic execution.

Thirteen native cases cover all three outcomes, unverified caller staging,
denial before protected reads, post-read cancellation/mapping revocation/
retention expiry, immediate/deferred cost-audit rollback and changed trusted
policy. Full local gates: 945 passes, 573 native skips; Ruff/format, mypy 165,
OpenAPI export and diff checks passed. Native acceptance passed above.
Durable explicit review approval, SELECT issuance/execution and results remain
unfinished and disabled.

## Trusted plain-EXPLAIN driver: accepted

Corrected implementation `e0c877e263eeac91dbb2cbd5825d08ce8f70e3d9` passed
[Actions 47556866797](https://github.com/om306316/QueryPilot/actions/runs/47556866797):
1,505 backend/AI cases, 47 frontend cases, all three Chromium cases, all
backend/frontend/containers jobs, migration/drift and Redis-worker verification.
All eighteen driver cases passed, including real forced-policy EXPLAIN and the
unchanged no-SELECT assertion.

Initial [Actions 47555843755](https://github.com/om306316/QueryPilot/actions/runs/47555843755)
at `1bac08b147afa89ae0a1181a8bfb24019b19ae77` passed migrations/drift,
frontend/containers and 1,504 cases. The one actual-source driver case correctly
failed the existing reader guard because its new disposable database retained
PostgreSQL's default PUBLIC temporary-table privilege. The fixture now revokes
CREATE/TEMPORARY on only that disposable database; production reader checks
and original no-SELECT assertions remain unchanged. Corrected acceptance passed above.

`services/source_probe_driver.py` resolves credentials exactly once for an owned
issued probe, independently re-reads the protected statement and exact mapping,
and checks current lease/request/source/catalog/credential/mapping authority
before DNS, immediately before TLS connect, and again before plain EXPLAIN.
The remaining original dispatch window bounds preparation, connection,
EXPLAIN, encrypted staging and observation commit together. The driver uses
the existing verified reader/forced UUID policy primitive and never dispatches
an analytical SELECT. The shared admission conversion preserves existing
reservation behavior.

Migration31 and `models/source_probe_driver.py` add an immutable tenant/owner
observation linked to the exact encrypted estimate and all probe/resolution/
reservation/current-source pins. Its audited INSERT occurs only after the driver
obtains an actual assessment and stages it successfully. A staged estimate
alone is not a driver observation. Errors or cancellation leave the earlier
irreversible issued marker uncertain; credential resolution prevents automatic
redispatch. A receipt still requires independent cost and SELECT gates.
Observation INSERT must remain a trusted driver-process privilege, not an API,
tenant or generic estimate-writer privilege. Default registration remains absent.

Eighteen native cases cover one-time dispatch, source denial, post-connection
revocation, uncertainty, audit/commit rollback, native metadata binding,
immutability, RLS, deadline cancellation and control-plane-to-real-PostgreSQL
forced-policy EXPLAIN without SELECT. That integration replaces only network
transport with a disposable loopback connection; it does not claim a combined
real DNS/TLS driver run. Existing native TLS transport cases remain independent.
Two offline cases verify the new authority callback runs after DNS and before
connect, denying revoked authority without a handshake. Dependent mutation
fixtures include the new FK child without changing original guard assertions.

Full local gates: 945 passes, 560 native skips; Ruff/format, mypy 164,
OpenAPI export and diff checks passed. Actual migration/drift and native
integration acceptance passed above. No live model/customer-source calls,
default dispatch, paid resources or SELECT activation were added.

## Immutable protected estimate staging: accepted

Corrected implementation `24a03ecf5ff8485a9a97f380b66e62e69cce4938` passed
[Actions 47553746923](https://github.com/om306316/QueryPilot/actions/runs/47553746923):
1,485 backend/AI cases, all backend/frontend/containers jobs, migrations/drift,
Redis worker verification, 47 frontend cases and all three Chromium cases.
This accepts staging, the native UUID correction and the retained reader below.

[Actions 47551782954](https://github.com/om306316/QueryPilot/actions/runs/47551782954)
at `d27605f2e345db690c38c365c836810396225d68` passed migrations/drift,
frontend/containers and 1,463 cases; eight staging cases reached protection but
rejected asyncpg's UUID subtype. A local reproduction confirmed this subtype is
a UUID with identical canonical bytes. Context validation now accepts UUID
instances, still rejects non-UUID inputs, and an offline native-subtype case
checks identical AAD and encrypted readback in both directions. Native acceptance
of this correction passed in the final accepted run above.

Initial [Actions 47551096163](https://github.com/om306316/QueryPilot/actions/runs/47551096163)
at `0047d3f39ac500dd897aa5387071cebe98099467` passed migrations/drift,
frontend/containers and1,463 cases. Eight staging cases stopped at privilege
preflight: the fixture granted ID SELECT but not the organization/owner columns
used in its duplicate-query predicates. The fixture now grants only those three
metadata columns; ciphertext SELECT stays denied. Production guards and original
test expectations are unchanged. Corrected native acceptance passed above.

Migration30 and `models/source_probe_estimates.py` persist one encrypted estimate
per exact owned issued probe and one-time credential resolution. Forced tenant/
owner RLS, immutable-table guards and exact resolution/probe/reservation/current-
source insertion guards bind the source/plan/mapping/catalog/credential/index
pins. The original dispatch deadline stays capped by the live probe; a separate
retention clock is bounded to one hour. Dependent native mutation fixtures include
the new FK child without changing their original guard assertions.

`services/source_probe_estimates.py` fixes the trusted cost policy, derives the
SQL digest from the current protected selected statement, revalidates mapping/
admission and current resolution before wrapping, then rechecks current authority
before atomic audited INSERT. It never selects staged ciphertext; the native
writer fixture grants only ID/owner-key metadata reads and verifies ciphertext SELECT denies.
Duplicate staging denies before further plan/mapping unwrap.

The receipt deliberately requires current driver evidence and a cost gate:
staging caller-supplied structured estimates cannot prove EXPLAIN ran, authorize
SELECT or manufacture an observed connection. No driver, cost approval or default dispatch is registered. A staged-estimate
reader is accepted below and independently unregistered.
Sixteen native cases cover uniqueness/encrypted readback, ciphertext-blind
staging, denial before unwrap, policy mismatch, post-wrap user revocation,
audit/commit rollback, immutability, RLS and forged resolution pins.
Initial local gates:942 passes,529 native skips; Ruff/format, mypy162,
OpenAPI export and diff checks passed. Final combined gates below and the
accepted native run supersede the initial skipped-only staging verification.

## Current-authority retained estimate reader: accepted

The final lock-release correction passed Actions 47553746923 at the revision
recorded above, including all thirteen reader cases and unchanged mapping-race
assertions. No production driver or live model/customer-source dispatch was enabled.

[Actions 47552750025](https://github.com/om306316/QueryPilot/actions/runs/47552750025)
at `6c268c05da9e72ffba4aa43102ff9a1a2f9fbe57` passed migrations/drift,
frontend/containers and 1,484 cases, including all staging cases and the native
UUID correction. One post-unwrap mapping-revocation case timed out because the
reader held the source authorization tenant lock across key unwrap while the
revoker needed that same lock. Unwrap now occurs outside the metadata transaction;
the final current-authority/context check and audit still commit together before
release. The original race assertion is unchanged. Corrected acceptance passed above.

`SourceProbeEstimateReader` in `services/source_probe_estimates.py` selects only
the exact owned job/lease record, checks live request and source/catalog/metric/
credential/column-policy authority and an unrevoked exact mapping before any
protected read. It independently reads the current protected plan and mapping,
re-admits the exact statement and binds its SQL digest before estimate unwrap.
Retention and current authority are checked again before atomic audited return;
audit or commit failure prevents payload release. Retention is separate from the
expired dispatch window and never extends dispatch authority.
No control-database transaction or tenant lock spans the external key unwrap.

The hidden-payload receipt still requires current driver evidence and a cost
gate. This reader cannot certify EXPLAIN, authorize SELECT, complete a job or
expose a default API/worker path. Thirteen native cases cover current-owner
readback/audit, dispatch-vs-retention clocks, denial before unwrap, post-unwrap
revocation/expiry, immediate/deferred audit rollback, timeout and SQL mismatch.
Local gates before the UUID correction: 942 passes, 542 native skips;
Ruff/format, mypy 162, OpenAPI export and diff checks passed.
Final combined local gates: 943 passes, 542 native skips; Ruff/format,
mypy 162, OpenAPI export and diff checks passed. Combined native acceptance
passed in the run recorded above.

## Protected probe-estimate contract: accepted

`security/source_probe_observations.py` defines a strict canonical protected
estimate contract, not an observed connection or durable source result.
It revalidates estimate shape, finite exact cost, node/row/volume budgets and
recomputes all within-estimate/review/hard-rejected reasons. A caller cannot
downgrade a rejected estimate or remove/duplicate its reasons.
`ai_engine/sql/explain.py` shares the same validated classifier with the native
raw EXPLAIN parser; valid native parsing and threshold behavior are unchanged.

The unchanged16KiB credential envelope uses a separate purpose and binds exact
organization/owner/job/lease/plan/probe/mapping/source/catalog/credential/
observation IDs, selected statement index, SQL digest and canonical UTC clocks.
Retention is positive and at most one hour; equivalent timezone offsets retain
the same AAD. Decryption rejects noncanonical authenticated documents and
cross-context swaps before exposing the contract.

Thirty-seven new offline cases cover all cost dispositions, identity/index/
SQL/clock swaps, malformed estimates, classification forgery, invalid contexts,
noncanonical plaintext and exact SQL pin mismatch. Targeted gates:422 passes,
9 native skips including AI-engine and protected result regression cases;
Full local gates:942 passes,513 native skips; Ruff/format, mypy160,
OpenAPI export and diff checks passed.
Implementation `96536b8b2e89f2ed4aca7f31ff35367bb59e2bcc` passed
[Actions 47549529128](https://github.com/om306316/QueryPilot/actions/runs/47549529128):
1,455 backend/AI cases, all backend/frontend/containers jobs, native
migrations/drift, Redis worker verification and all three Chromium cases.
No source driver, observation table, cost approval or SELECT activation
is implemented by this contract; current authority and trusted driver evidence
remain necessary before durable observation.

## One-time issued-probe credential resolution: accepted

Initial [Actions 47547321627](https://github.com/om306316/QueryPilot/actions/runs/47547321627)
at `f18baa10319ad99cf33952157342e3602ec2e9cd` passed native migrations/drift and
1,408 tests. Four rollback assertions incorrectly counted all retained native
fixture tenants through the privileged owner connection. The expected reader-
mismatch/revocation/audit/commit exceptions were correctly raised; assertions
now count only the exact current probe ID. Production guards and original
exception expectations are unchanged.
Correction `061d9569bdd55a387ee0070da9569045b759d96f` passed
[Actions 47548302551](https://github.com/om306316/QueryPilot/actions/runs/47548302551):
1,418 backend/AI tests, all backend/frontend/containers jobs, native
migrations/drift, Redis worker verification and all three Chromium cases.
This also accepts protected credential decoding and the scoped probe primitive.

Migration29 and `models/source_probe_credentials.py` add an immutable one-per-
probe credential-resolution ledger with forced exact organization/owner RLS,
same-owner probe and same-source credential FKs. Native exact issued-probe,
reservation and current-source guards bind all pins and clip the resolution
to the original probe deadline. Existing FK mutation fixtures include the new
child so preflight does not mask the original immutable-trigger assertions.

`services/source_probe_credentials.py` requires a live owned job/reservation/
issued plain-EXPLAIN marker, current protected plan/mapping and configured
endpoint before unwrap. It independently revalidates the protected statement
index/SQL, decrypts only the exact current source credential, rejects a username
different from the attested reader, and rechecks current authority after unwrap.
Secrets remain ephemeral and are returned only after the immutable resolution
and audit commit. Duplicate resolution fails before any additional unwrap.
No plaintext credentials, SQL or source results are stored in this ledger.

Twenty new native cases cover uniqueness, current-authority denial before
unwrap, exact reader mismatch, post-unwrap user revocation, audit/commit
rollback, immutability, tenant/owner RLS and forged credential/index/deadline
pins. Full local gates:902 backend/AI passes,510 native skips; Ruff/format,
mypy159, OpenAPI export and diff checks passed. Native migration/drift and
integration acceptance passed in the corrected run above. No source connection or default
resolver/driver registration, EXPLAIN observation, cost approval or SELECT
dispatch is implemented by this increment.

## Scoped plain-EXPLAIN primitive: accepted

`probe_postgres_scoped_statement` shares exact statement/scope admission with
the bounded SELECT primitive, establishes the existing verified reader role
and forced exact UUID source policy transaction, then performs only bounded
plain EXPLAIN. It preserves within-estimate/review/hard-rejected dispositions
without opening a result cursor or promoting any estimate to SELECT approval.
Three offline cases reject changed admissions/scopes before touching a
connection and verify estimate-only behavior. Three native cases inspect actual
cursor statements, require exactly one `ANALYZE FALSE` EXPLAIN, verify the
analytical SELECT is never dispatched and check the transaction returns idle.
Full local batch:905 backend/AI passes,513 native skips; Ruff/format and mypy159
passed; native cases passed in Actions47548302551 above.
No default driver, connection factory or observation storage is enabled;
the supplied connection remains an internal primitive, not control-plane authority.

## Protected source credential decoding: accepted

`PostgresCredentials.from_plaintext` is the narrow internal decoder needed by
the forthcoming issued-probe credential resolver. It accepts only the existing
canonical protected credential format, with strict field validation and the
unchanged 16KiB bound. Duplicate fields, alternate encoding/order/whitespace,
invalid UTF8, invalid secrets and extra/coerced fields fail with the existing
redacted protection error. A protected round trip preserves Unicode and
escaped password characters without exposing them in representations.
This decoder does not unwrap by itself, authorize a source, record a resolution,
connect or enable dispatch. Current issued-effect/lease/mapping/reader-role
checks and one-time audited resolution are accepted above.
Sixteen new decoder cases passed. Full local validation:902 backend/AI passes,
490 native PostgreSQL skips; Ruff/format and mypy157 passed. This pure decoder
was added after the probe-issuance acceptance push and passed in the corrected
one-time credential-resolution native acceptance run above.

## Immutable plain-EXPLAIN probe issuance: accepted

Migration28 and `models/source_probe_effects.py` persist one irreversible
`plain_explain` issued marker per owned reservation. The marker remains
`issued_unknown`: it does not claim a connection, EXPLAIN, SELECT or completed
job. `services/source_probe_effects.py` checks the current reservation/owner/
lease/source/plan/mapping before decrypting, re-reads the current protected plan
and mapping, re-admits the selected SQL and rechecks authority before an audited
atomic INSERT. Native exact-reservation and shared current-source guards bind
all metadata, prevent expiry extension/SELECT substitution and enforce forced
tenant/owner RLS. Existing immutable-table FK fixtures include the new child.

Eleven native cases cover uniqueness/unknown state/live job, unowned/revoked/
cancelled denial, immutable mutations, audit rollback, post-unwrap revocation,
owner/tenant RLS and native kind/expiry rejection. One result-codec case adds
lossless UTF8, null/bool/int/signed-zero/Decimal/date/aware-datetime readback.
Initial [Actions 47544872733](https://github.com/om306316/QueryPilot/actions/runs/47544872733)
passed frontend/containers and migrations/drift, with 1,375 backend cases passing.
One cancellation fixture expected only `AccessDenied`, while the existing live
job gate correctly raises `StaleJobLease`. The fixture now accepts these two
explicit repository denial types and additionally verifies no unwrap or issued
marker. Production lease/authorization behavior is unchanged.
Correction `4aaef18c6b3e30006987818f73779f0647cc022c` passed
[Actions 47545665695](https://github.com/om306316/QueryPilot/actions/runs/47545665695):
1,376 backend/AI tests, all backend/frontend/containers jobs, native
migrations/drift, Redis worker verification and all three Chromium cases.
This accepts the issued-intent boundary, not external source execution.
No source connection, credential resolver, probe observation, cost approval,
issued SELECT, protected result persistence or default dispatch is registered.

## Protected result contracts and immutable query reservations: accepted

`services/source_result_payloads.py` validates the complete typed result shape,
canonical scalar encoding, exact SQL digest, admitted row cap and bounded
within-policy estimates before encryption. Full results up to131,072 bytes
use at most eight existing16KiB credential envelopes. A unique bundle ID,
chunk index/count/complete length and purpose-bound owner/job/lease/plan/effect/
mapping/source/catalog/credential/result/SQL/row-limit/clocks prevent missing,
reordered or cross-encryption spliced chunks. Credential encryption limits
are unchanged. Retention context is bounded to one hour. This is a protected
contract, not durable result storage or proof that a query ran.

Migration27 and `models/query_reservations.py` persist one immutable statement
slot per owned staged plan. `services/query_reservations.py` reads the protected
current plan, resolves the current mapping, re-admits the selected SQL against
that exact relation and rechecks mapping/plan/current pins under the owner lock.
Reservations contain no plaintext SQL/parameters/results, require audit commit,
and expire within10 seconds clipped to plan/job/lease limits. Native INSERT
checks live owner/lease/source/catalog/grants/column policy/approved metric and
nonrevoked matching mapping. Forced owner/tenant RLS, uniqueness and immutable
UPDATE/DELETE/TRUNCATE protect the ledger. All directly dependent immutability
fixtures include the new FK child without changing guard assertions.

Thirty-one result codec cases and five offline/fourteen native reservation
cases cover exact full-size bounds, all cryptographic pins, bundle splicing,
shape/estimate validation, invalid indices before unwrap, current authority,
owner RLS, clipped distinct statement slots, native revocation checks,
post-resolution revocation, exact mapped SQL and audit rollback.
Actual [Actions 47543336424](https://github.com/om306316/QueryPilot/actions/runs/47543336424)
passed all jobs at `6b6c31a380626af18b88000b74d69cc57138fade`:
**1364 backend/AI cases,47 frontend cases and three connected Chromium cases**.
This accepts actual immutable owner-scoped reservations, current mapping/plan/
native source pins, re-admission, audit rollback and FK-dependent guards,
plus result codec cases, migrations/drift, TLS, Redis worker, Compose and browser
gates. Local backend: **885 passed,479 PostgreSQL skips**, Ruff check/format,
strict mypy **154 application files**, OpenAPI generation and diff checks pass.
Estimates, review approvals,
issued/observed effects, source credential dispatch, durable protected results,
reconciliation/finalization and default analytical registration remain incomplete.
No model/customer-source calls or live registration are enabled.

## Explicit protected source tenant mappings: accepted

Migration26 and `models/source_row_mapping.py` add immutable administrator
attestations and append-only revocations under forced organization RLS.
`security/source_row_mapping.py` binds encrypted exact reader/policy/UUID
selections to organization, creator, mapping, source, catalog, credential and
creation time, using the existing16KiB purpose-bound envelope boundary.
`services/source_row_mapping.py` requires current administrator and independently
visible catalog metadata at attestation, and current query grants/column policy
at resolution. It validates the exact non-null UUID column before unwrap;
query resolution does not borrow catalog-read permission. Writes/revocations/
reads require committed audit. Separate wrap/read database privileges keep the
writer blind to ciphertext. A revoked mapping cannot be reused or silently
replaced: a fresh catalog version is required for reattestation of that relation.

Sixteen offline codec cases and nineteen PostgreSQL cases cover cryptographic
context/pins, invalid scopes, current authority, native actor/catalog guards,
tenant RLS, immutable update/delete/truncate, independent query authorization
and audit rollback. The catalog immutability fixture includes the new FK
dependents without weakening its original guard assertion.
Initial [Actions 47540910643](https://github.com/om306316/QueryPilot/actions/runs/47540910643)
passed frontend and containers, including migrations/drift and browser gates.
Backend passed1312 cases but two new native fixture assertions failed:
changing the copied insert's membership revision made a stale catalog grant
mask the administrator guard; missing `user_revision` SELECT made privilege
preflight mask the immutable UPDATE trigger. The copied stale actor stamp and
explicit test-only column SELECT are corrected without weakening assertions
or production guards.
Corrected [Actions 47541560676](https://github.com/om306316/QueryPilot/actions/runs/47541560676)
passed all jobs at `fdd5664204395ea9d54220ce3bfba44370a0f570`:
**1314 backend/AI cases,47 frontend cases and three connected Chromium cases**.
Actual PostgreSQL accepts immutable encrypted mappings/revocations, current
source/admin/query/column guards, wrap blindness, forced RLS and audit rollback,
plus migrations/drift, TLS, Redis worker, Compose, contracts and browser gates.
Local frontend generated contracts/typecheck/lint,47 cases and build pass.
Local backend: **849 passed,465 PostgreSQL skips**, Ruff check/format,
strict mypy **150 application files**, OpenAPI generation and diff checks pass.
This is internal explicit operator attestation, not a client/model-declared
mapping, native policy proof, query issuance or reusable execution permission.
Default source/model dispatch remains disabled. Independent current mapping/
credential/effect/cancellation and protected result gates remain incomplete.

## Bounded scoped source-query primitive: accepted

`connectors/postgres_query_reader.py` composes exact SQL re-admission, the locked
forced-RLS transaction and strict non-ANALYZE estimates before SELECT. Review
and hard rejection stop before the server cursor. Results are fetched in batches
of at most32 under the admitted row cap, with at most32 unique identifier columns,
lossless typed scalar cells using existing4KiB text/precision bounds, and a
complete serialized result ceiling of131,072 bytes. Oversize/unsupported rows
reject without partial output or coercion. SQL/rows stay repr-hidden; the returned
status requires protected result persistence. Shared estimate dispatch can run
inside the already established scoped transaction without releasing its lock.

Eight offline cases cover unsupported/oversized cells, row-width mismatch and
exact complete byte-cap acceptance versus one-byte rejection. Five PostgreSQL
cases cover actual server-cursor RLS-filtered Decimal aggregate results,
review/hard estimate stops and cell/complete result rejection with connection
recovery. This is an explicitly supplied-connection primitive, not control-plane
authority: source mapping, immutable query effects/approvals/current credentials/
permissions/cancellation and protected evidence/results remain separate gates.
No default API/worker or customer-source connection is enabled.
Actual [Actions 47538992311](https://github.com/om306316/QueryPilot/actions/runs/47538992311)
passed every job at `cd37805c11e17c448fe9a40c38b8ad1bb86bb426`:
**1279 backend/AI cases,47 frontend cases and three connected Chromium cases**.
This accepts actual scoped server-cursor/Decimal/cell/result/review boundaries,
plus unchanged source RLS/estimates, migrations/drift, TLS, Redis worker,
Compose, contracts and browser gates. No live model/customer-source call occurred.
Next: immutable source tenant mapping/approval/effect and protected result
storage before any default analytical dispatch.
Local backend: **833 passed,446 PostgreSQL skips**, Ruff check/format, strict
mypy **147 application files**, OpenAPI generation and diff checks passed.

## Native fixed-tenant source RLS boundary: accepted

`connectors/postgres_row_scope.py` holds a bounded read-only transaction and
relation lock while verifying PostgreSQL17 source-enforced RLS. An explicit
trusted operator selection supplies the exact source relation/reader/policy/
UUID tenant column/value. Shared reader/relation controls reject privileged,
switched/member/write/owner/inherited source posture; RLS must be enabled,
forced and active with a non-null built-in UUID column and exactly one applicable
reader-only permissive SELECT policy. Its server-canonical expression must be
the exact fixed UUID equality, not arbitrary SQL, public/broader/session-dependent
policies or guessed application WHERE filters. The lock remains held while the
caller is inside the context; observations are not reusable authority.

Eleven offline cases reject invalid selections and broadened expressions.
Eight PostgreSQL cases check actual cross-tenant row filtering without a WHERE
clause, read-only controls, disabled/unforced RLS, public/broad/session/other
tenant policies and wrong reader identity. Shared reader transaction setup is
used by catalog/estimate/RLS code; the catalog mock now models real BEGIN/exit
transaction state. No operator tenant-mapping attestation/registration, source
credential resolver, analytical query/approval/effect/result or default API/
worker is added. Customer/source calls remain disabled.
Actual [Actions 47537892146](https://github.com/om306316/QueryPilot/actions/runs/47537892146)
passed every job at `34fc935ae70190a152a233022f9778e33a69e7a4`:
**1266 backend/AI cases,47 frontend cases and three connected Chromium cases**.
This accepts actual forced-RLS cross-tenant filtering/rejection and unchanged
catalog/estimate behavior, plus full migration/drift, TLS, Redis worker,
Compose and browser gates. No live model/customer-source call occurred.
Local backend: **825 passed,441 PostgreSQL skips**, Ruff check/format, strict
mypy **146 application files**, OpenAPI generation and diff checks passed.

## Immutable protected SQL staging: accepted

Migration25 and `models/metric_plan_records.py` add one protected plan per job:
forced tenant/owner RLS, immutable UPDATE/DELETE/TRUNCATE guards, owner/lease/
source/catalog/version foreign keys and bounded envelopes. Native INSERT
guards require the current owned running lease/request, exact candidate/source/
metric approval, current catalog/credentials/query grants/column policy and
fresh expiry clipped to the lease/job and at most30 seconds.
`services/metric_plan_records.py` builds SQL internally from the owned candidate;
callers cannot submit SQL. It checks current pins before wrapping and commits
the audit with the row before returning a receipt. The separate reader checks
owner/lease/expiry/source pins before unwrap, commits the read audit, compares
the complete payload with independently recomputed current SQL, and checks
source/lease again before release. Wrap-role ciphertext SELECT remains denied.

Sixteen PostgreSQL cases cover current encrypted roundtrips, blinded writer,
duplicate staging, actual owner/tenant RLS, cancellation/captured expiry/query
revocation before unwrap, post-comparison revocation, native immutability/raw
insert lease/metadata guards and deferred store/read audit failure. Dependent
TRUNCATE-test lists include the new child table without weakening assertions.
No source credential/client, executable approval/effect, SQL dispatch or default
API/worker registration is introduced. Plans remain `requires_execution_gates`.
Actual [Actions 47536661328](https://github.com/om306316/QueryPilot/actions/runs/47536661328)
passed every job at `3c45f80bd3510b7805f4869be928f2b40ac5a2dd`:
**1247 backend/AI cases,47 frontend cases and three connected Chromium cases**.
This accepts actual migration/drift and protected current SQL staging/owner
RLS/native guards/audit rollback, plus unchanged TLS, Redis worker, Compose,
contracts and browser gates. No live model/customer-source call occurred.
Next: source-enforced row-scope verification and separate query effect/
approval/execution/result gates; no default analytical dispatch is enabled.
Local backend: **814 passed,433 PostgreSQL skips**, Ruff check/format, strict
mypy **145 application files**, OpenAPI generation and diff checks passed.

## Protected exact metric plan contracts: accepted

`services/metric_plan_payloads.py` defines a bounded, frozen, versioned internal
SQL plan payload with exact source/credential/grant/column/catalog/metric/approval
pins, canonical frozen windows and per-statement SQL digests/row limits.
Tagged parameters preserve text versus date/datetime, bool versus integer,
float signed-zero/bit representation and Decimal precision/scale. Shared
`validate_bindings` retains original SQL admission bounds; parameters are never
turned into interpolated SQL. Full plaintext is capped at 16,384 bytes.
Purpose-bound envelope protection authenticates tenant/owner/job/lease/plan/
source/metric/catalog IDs and creation/expiry instants. Encrypt revalidation and
canonical decrypt checks reject validation bypasses, duplicate/unknown/noncanonical
documents and scope/context substitutions. SQL/parameters/lease stay repr-hidden.
Exact comparison against a separately current plan is not an authorization check.

Forty-three offline cases cover typed roundtrips, invalid values, complete byte
ceilings, masking, source/lease/purpose/expiry tampering, calendar/SQL/authority
pin mismatches and revision/grant/parameter changes. The existing native
candidate golden path additionally checks serialization of actual current pins.
No PostgreSQL staging row, execution artifact signature, approval, source query
dispatch or API/worker registration is added. Immutable native storage/current
revalidation and independent source isolation/execution/result gates remain.
Actual [Actions 47526189990](https://github.com/om306316/QueryPilot/actions/runs/47526189990)
passed every job at `1ed0050a1fd02db1dd9ab91d5cefd1ff9786d6be`:
**1231 backend/AI cases,47 frontend cases and three connected Chromium cases**.
This accepts lossless plan protection and actual current candidate pin
serialization, plus unchanged SQL admission, source estimates, migrations/drift,
TLS, Redis worker, Compose and browser gates. No live model/customer-source
call, native SQL staging or analytical execution was enabled.
Local backend: **814 passed,417 PostgreSQL skips**, Ruff check/format, strict
mypy **142 application files**, OpenAPI generation and diff checks passed.

## Native admitted-query estimates: accepted

`connectors/postgres_estimates.py` re-admits exact canonical SQL against a trusted
query-visible relation before touching the supplied connection. Shared catalog
reader/relation guards enforce actual nonprivileged SELECT-only source posture;
fixed read-only transaction/settings, structural lock and timeouts bound plain
non-ANALYZE EXPLAIN. Wire JSON passes through the strict bounded estimate parser;
only assessment metadata returns. Seven offline and seven native cases cover
admission tampering/projection changes, actual estimate tiers and unsafe
source role/transaction rejection, including column-only UPDATE grants missed
by table-level privilege probes. The shared relation check now rejects column
INSERT/UPDATE/REFERENCES rights too. Existing catalog behavior retains its tests.
No default connection factory, source credential resolution, source row-isolation
proof, API/worker registration or analytical SELECT is introduced.
Actual [Actions 47524984979](https://github.com/om306316/QueryPilot/actions/runs/47524984979)
passed every job at `7024a19f13a843501f5106e55e1381f546baba1a`:
**1188 backend/AI cases,47 frontend cases and three connected Chromium cases**.
This verifies actual parameterized EXPLAIN at each estimate disposition,
column-only write-role rejection and unchanged source catalog behavior, plus
the full PostgreSQL migration/drift, TLS, Redis worker, Compose and browser gates.
No live model/customer-source call or analytical query dispatch was enabled.
Next: protected immutable SQL staging and independently verified execution gates.
Local backend: **771 passed,417 PostgreSQL skips**, Ruff check/format, strict
mypy **141 application files**, OpenAPI generation and diff checks passed.

## Durable candidate to selected SQL planning: accepted

`services/candidate_metric_plans.py` routes the encrypted owned candidate through
current independent `query.execute` authorization using its immutable request
source/key/version observation. It checks the live request/lease before decrypt
and again before release; model egress consent never substitutes for query
permission. `MetricPlanningService.plan_candidate` verifies exact metric
reference/revision/currency and recomputed frozen windows. Explicit dimension
tuples compile only requested approved dimensions; empty means a total rather
than grouping by every available dimension. Default `None` preserves legacy
all-dimension plans, and unused dimensions need not be query-visible.
No execution artifact, source credential/client or query dispatch is enabled.

Five offline cases cover totals and exact dimension selection. Ten PostgreSQL
cases cover encrypted candidate/source/calendar binding, selected-column query
grants, independent model/query authority, owner/cancellation denial before
decrypt, post-decrypt query revocation, revision/currency/window tampering and
deferred planning audit rollback. A separate actual synthetic read-only query
checks the cross-region total with unused-region permission absent.
Actual [Actions 47518169426](https://github.com/om306316/QueryPilot/actions/runs/47518169426)
passed every job at `4be3a1093af0d8f8f025e7d05c93be76b72f1599`:
**1174 backend/AI cases,47 frontend cases and three connected Chromium cases**.
The coordinator verified the completed run/logs after this session's watcher
lost GitHub connectivity; no rerun was needed. This accepts actual candidate
planning, independent query authority and synthetic total semantics, plus
unchanged migrations/drift, TLS, Redis worker, Compose and browser gates.
Next: source-bound estimates and immutable execution/approval/result gates;
no analytical execution or default live dispatch is enabled.
Local backend: **764 passed,410 PostgreSQL skips**, Ruff check/format, strict
mypy **140 application files**, OpenAPI generation and diff checks passed.

## Bounded durable scoped graph: accepted

`services/metric_intake.py` connects the existing bounded LangGraph to exact
protected input, immutable per-call reservations/issued markers, sealed
one-time keys, conservative durable observations and encrypted checkpoints.
Classification sends question text only; extraction separately requires the
exact metric consent and sends only its approved monetary vocabulary projection.
Canonical schema/instructions/input/output-token bounds reject other requests
before any reservation or provider creation. No retries follow issue.
`services/model_dispatch.py` shares current lease/profile/key checks with the
unchanged question classifier and additionally checks exact scope/payload/
source/catalog/column/definition pins before scoped send.
Unknown usage remains unknown; known input-token overshoot is retained.
Non-candidates stop intake, while a candidate remains non-executable and does
not mark the analytical job successful.

Six offline cases cover payload/instruction/schema/type/token substitution
and third-call denial before side effects. Twelve PostgreSQL cases cover actual
HTTP mock transport, separate wire/ledger scopes, sealed keys, version2
candidates, no replay, rejection/clarification, rate limits, malformed output,
token overshoot, source revocation after key resolution, in-flight cancellation and deferred issuance/
key/checkpoint audit failure.
No default network factory, worker/API registration or source SQL is enabled.
Local backend: **759 passed,399 PostgreSQL skips**, Ruff check/format, strict
mypy **139 application files**, OpenAPI generation and diff checks passed.
Actual [Actions 47508296146](https://github.com/om306316/QueryPilot/actions/runs/47508296146)
passed every job at `a1c4b0ac666f74c2bda2aea78c70623b9d53f0bf`:
**1158 backend/AI cases,47 frontend cases and three connected Chromium cases**.
This verifies actual PostgreSQL/HTTP mock graph dispatch, encrypted checkpoints,
immutable scope/accounting, cancellation/revocation/deferred audit and unchanged
question-only classification, plus migration/drift, TLS, Redis worker, Compose,
audits and generated contracts. No live model/customer-source call occurred.
Next: bind the durable candidate to independently authorized selected-dimension
SQL planning and secure execution gates. The broader product remains incomplete.

## Exact scoped intake context: accepted

`services/metric_intake_context.py` binds one protected owned question to the
exact currently consented approved metric. It requires a live owned lease,
checks and audits source/metric/profile authority before question decrypt and
again before returning, and preserves source/catalog/metric UUIDs, digest,
actual metric version revision and clipped expiry. Frozen clock/timezone stay
local; the dedicated model payload includes only the question and one approved
monetary vocabulary projection. COUNT metrics reject explicitly rather than
acquiring an invented currency. Returned context requires current dispatch
gates and is not a signed/executable capability.
No model key, provider, graph, worker/API dispatch or source query is connected.

Five offline cases cover exact vocabulary/version/currency, explicit COUNT
rejection, payload shape/masking and invalid consent IDs before any decrypt.
Six PostgreSQL cases cover actual version2 binding, wrong/revoked/cancelled
authority before decrypt, revocation after question read and deferred metadata
audit failure.
Local backend: **753 passed,387 PostgreSQL skips**, Ruff check/format, strict
mypy **137 application files**, OpenAPI generation and diff checks passed.
No frontend/API contract changed.
Actual [Actions 47506707788](https://github.com/om306316/QueryPilot/actions/runs/47506707788)
passed every job at `09668f3848ef97b96e840e3bd208a86be1e8a555`:
**1140 backend/AI cases,47 frontend cases and three connected Chromium cases**.
Actual PostgreSQL confirms version2 binding, current-authority and post-read
revocation checks, no model-key unwrap and deferred metadata audit rollback.
Migration/drift, TLS, Redis worker, Compose, audits and generated contracts
also passed. No provider/source call or analytical graph was activated.
Next: compose exact payload/key/effect scope with bounded durable graph dispatch;
the broader product remains incomplete.

## Explicit metric-scoped key resolution: accepted

`ModelKeyResolver.resolve_metric` requires an exact metric consent UUID and
preserves the question-only `resolve` operation. Both use the original current
owner/lease/profile/credential, unobserved and once-only checks. The scoped path
reauthorizes current source/catalog/columns/definition before unwrap and again
after crypto, clips the secret deadline to metric consent, and commits its
scope-bound immutable resolution and distinct audit before returning.
Migration24 adds an owner-bound optional consent FK and replaces the blanket
question-key scope guard with exact effect/resolution scope matching plus an
independent current metadata guard. Original key authority guards still run.
No model client, question reader, dispatcher or analytical worker is activated.

Four offline cases reject invalid explicit consent IDs before opening a
transaction or silently falling back to question scope; the same check fixes
the directly related explicit issuance operation. Twelve PostgreSQL cases cover
exact once-only resolution, no implicit upgrade/downgrade, stale source grants,
columns and approvals, cancelled/observed jobs, post-crypto invalidation,
independent missing/wrong/revoked scope checks and deferred audit rollback.
Reader metadata grants do not include source credential ciphertext.
Local backend: **748 passed,381 PostgreSQL skips**, Ruff check/format and strict
mypy **136 application files** passed. Local skips alone are not proof of
migration/PostgreSQL behavior.
OpenAPI generation, frontend generated contracts/typecheck/lint, all **47 cases
in one single-worker run**, production build and diff checks also passed.
Existing upstream Zod annotation and Vite chunk-size warnings remain unchanged.
First [Actions 47504491132](https://github.com/om306316/QueryPilot/actions/runs/47504491132)
passed frontend and containers but failed the new PostgreSQL fixture: it retained
an ORM consent object after its session expired. The fixture now selects only
the UUID.
Second [Actions 47505145929](https://github.com/om306316/QueryPilot/actions/runs/47505145929)
passed frontend/containers and **1128 backend/AI cases**; one permission-probe
assertion used the wrong source credential table name. It now uses the mapped
`CredentialVersion.ciphertext` column, so a missing table cannot masquerade as
the required permission denial.
Actual [Actions 47505722705](https://github.com/om306316/QueryPilot/actions/runs/47505722705)
passed every job at `fcaac1db65e4fdb38f88adcf127ded3b0e99772d`:
**1129 backend/AI cases,47 frontend cases and three connected Chromium cases**.
This includes actual migration/drift, scoped key/metadata authority,
post-crypto invalidation, independent scope/permission checks, deferred audit
rollback, TLS, Redis worker, Compose, audits and generated contracts.
No model or customer-source dispatch occurred. Scoped graph delivery and live
analytics remain unimplemented; the separate context builder is recorded above.
[Scope and remaining delivery gates](architecture/model-credentials.md#explicit-metric-scoped-resolution).

## Metric-scoped issued markers: accepted

The model-effect ledger adds a separate `mark_metric_issued` operation and
receipt scope, preserving default question-text-only behavior. It reuses
transaction-local current consent loading, rechecks source/column/metric/profile
authority and clips the irreversible marker deadline to the metric consent.
Migration23 adds an owner-bound optional consent FK and independent exact-current
metadata INSERT guard. Existing immutable, lease, provider and observation checks
remain in force. Neither operation can upgrade/reissue a persisted marker.
The old question-only key resolver and its database ledger reject metric scope
before any unwrap; no provider, dispatcher or plaintext reader is activated.

Nine new PostgreSQL cases cover explicit scope and unknown usage, replay,
no implicit question-only upgrade, wrong/narrowed/observed authority, deferred
audit failure, independent database policy checks and API/database rejection
by the question-only key path. Related immutable TRUNCATE tests explicitly
include new FK dependents while preserving their original trigger assertions.
Local backend: **744 passed,369 PostgreSQL skips**, Ruff check/format, strict
mypy **136 application files** and OpenAPI generation passed.
Frontend generated contracts/typecheck/lint, all **47 cases in one single-worker
run**, production build and diff checks passed. Existing upstream build warnings
remain.
Actual [Actions 47502846071](https://github.com/om306316/QueryPilot/actions/runs/47502846071)
passed every job at `2181b3ba4e353ebab4d5263d23dd96a003be8b51`:
**1113 backend/AI cases,47 frontend cases and three connected Chromium cases**,
including migration/drift, scoped issuance, no-upgrade/replay, independent
metadata and question-key scope guards, deferred audit failure, TLS, Redis worker,
Compose, audits and generated contracts. No model/source dispatch occurred.
[Scope and remaining activation gates](architecture/model-policy.md#explicit-combined-scope-issuance).

## Exact single-metric model consent: accepted

`models/metric_model_consent.py`, `services/metric_model_consent.py` and migration22
add immutable consent for one exact approved definition, separate from existing
question-text consent. The current actor must be both administrator/source
operator and exact request owner. The receipt binds current request/question
consent/profile, source/catalog/metric digest and grant/policy IDs/revisions.
It never renews or switches an existing consent. Current authority and exact
pins are checked again before audited metadata resolution.
No model/key/source client, external-effect marker, HTTP delivery or job dispatch
is connected; returned definitions retain `requires_dispatch_gates`.

Nine actual PostgreSQL cases cover absent and question-only consent, exact
idempotent registration, selected columns and grant/metric/profile/owner
invalidation, same-tenant admin/foreign-owner denial, deferred audit failure on
consent and resolution, digest INSERT guard and immutable history.
Existing request/question/schema TRUNCATE cases include the new dependent table
so FK preflight cannot mask their exact original immutable-trigger assertions.
Local backend gate: **744 passed,360 PostgreSQL skips**, Ruff check/format,
strict mypy **136 application files**, OpenAPI generation and diff checks passed.
Frontend generated contracts, typecheck/lint, all **47 cases in one single-worker
run** and production build passed; existing upstream build warnings remain.
Actual [Actions 47501265066](https://github.com/om306316/QueryPilot/actions/runs/47501265066)
passed every job at `95df099e5d55d8f1d0bce0b6221d8371854b5f73`:
**1104 backend/AI cases,47 frontend cases and three connected Chromium cases**.
This includes actual migration/drift, independent consent/digest/RLS/current
authority checks, deferred audit rollback, TLS, Redis worker, Compose, audits
and generated contracts. These are synthetic/offline/disposable checks, not
model or customer-source dispatch.
The workflow is intentionally admin-owned and single-metric;
analyst delegation, consent UI, full-schema consent and combined-scope dispatch
remain unimplemented.
[Exact scope and limitations](architecture/model-policy.md#separate-single-metric-definition-consent).

## Approved metric SQL planning: accepted

`services/metric_plans.py` adds deterministic single-relation sum/count SQLGlot
compilation from exact approved definitions, explicit frozen complete-month
windows, bound dates/currency/text filters, named dimensions and bounded output.
The shared selected-catalog loader now accepts an explicit scope and returns
the current policy observation; transaction-local approved-definition loading
is reused without treating metadata grants as query authority.
Planning independently requires current `query.execute` eligibility and every
required column, records exact metric/approval/catalog/policy/source bindings,
and commits `source.metric.planned` before returning SQL observations.
No HTTP runner, model call, credential decryption or job dispatch is exposed;
plans and admissions remain `requires_execution_gates`.

Ten offline cases cover sum/count, SQL-looking parameter data, independent column
admission, reserved alias, row/fanout bounds and DST windows. Three new actual
PostgreSQL cases cover query grant/policy absence and narrowing, revocation,
stale grant/metric/catalog bindings, tenant denial, flushed audit rollback and
read-only synthetic ledger calculations against independent expected rows.
Local backend gate: **744 passed,351 PostgreSQL skips**, Ruff check/format,
strict mypy **134 application files**, OpenAPI generation and diff checks passed.
Frontend generated contracts, typecheck/lint, all **47 cases in one single-worker
run**, production build and three-case Chromium inventory passed. Existing
upstream Zod annotation and large-chunk build warnings remain.
No local PostgreSQL/Redis/Docker is available; skipped tests were not claimed as
integration evidence. Batched standard-runner
[Actions 47499488187](https://github.com/om306316/QueryPilot/actions/runs/47499488187)
passed every job at `0b58a9992bc848fed90dfe56e4eb52a0e0d388a9`:
**1095 backend/AI cases,47 frontend cases and three connected Chromium cases**.
Actual PostgreSQL validated independent query policies, frozen SQL/reference
calculations and flushed audit rollback. Migrations/drift, source TLS fixture,
Redis worker, Compose, audits and generated contracts passed. The browser
continues to deliver approved metadata only; this does not introduce an execution
endpoint or live model/source dispatch. `main` is unchanged; no paid provisioning
or PR was introduced.
[Authority and runner limitations](architecture/semantic-metrics.md#internal-deterministic-query-planning).

## Source-bound semantic metric drafts and approvals: accepted

Added semantic metric models, security contracts, service, API and migration21,
plus a shared current filtered-catalog loader. Definitions are bounded canonical
single-relation sum/count ASTs, with exact grain/date/currency/dimension/filter
bindings, immutable source/catalog/tenant/predecessor constraints and separate
exact-version admin approvals. Readers recheck current column policy; no SQL,
model context, source connection or analytical job is generated. The independent
gate is default-off and production-disabled.

Sixteen offline cases and six real PostgreSQL cases cover malformed formulas,
lossy types, hidden columns, canonical bytes, quotas, exact approvals/replay,
concurrent drafts, audit rollback, immutable history and CSRF HTTP delivery.
Focused local gate: 43 passed,17 PostgreSQL cases skipped; mypy133 files,
ruff passed. The disposable browser fixture now has a separate selected synthetic
ledger catalog and tests actual draft/approval delivery with no query grant.
The `/metrics` component-only reader adds five frontend cases for default gate,
text rendering, non-cache behavior, changed selectors, denial and mismatched
definitions; the browser stage also reads the approved definition through the UI.
Full local backend: 734 passed,348 PostgreSQL cases skipped; final targeted gate
16 passed,6 skipped. Final frontend generated types/typecheck/lint/build and
three-test browser inventory passed. The full prior 42-case suite had four
existing Account timeouts on the shared host; all seven Account and three App
cases passed in isolation with unchanged assertions/timeouts. Five new metric
cases passed after correcting a fixture's missing required platform flag.
All 47 frontend cases passed across those runs, not one full run.
Initial [Actions 47490337843](https://github.com/om306316/QueryPilot/actions/runs/47490337843)
passed frontend and containers, including actual semantic approvals/reader. Backend
had 1081 passes and one existing schema immutability-test failure: FK preflight
rejected TRUNCATE before its intended trigger because the new metric dependents
were omitted. The test now includes those dependents, preserving its exact
immutable-history rejection assertion and all production constraints.
Corrected [Actions 47497797200](https://github.com/om306316/QueryPilot/actions/runs/47497797200)
passed all jobs at `2fb10bca3f6738ac1004909263c9344bb3853b7d`:
**1082 backend/AI cases,47 frontend cases and three connected Chromium cases**
across the default-off/enabled stages, plus actual migrations/drift, TLS,
Redis worker, Compose, audits and generated contracts. The enabled stage creates
a draft, proves it cannot be read before approval, approves the exact version and
reads it through the component-only UI. No source/model execution occurred.
`main` remains `0101047b3f516c4a525c9c9efb64d3b1c8ad317d`; no paid provisioning or PR.
[Contract and remaining limitations](architecture/semantic-metrics.md).

## Phase 0 documentation record

| Deliverable | Files changed | Tests added | Checks executed | Known issues / next step |
|---|---|---|---|---|
| Architecture and contract proposal | [System design](architecture/system-design.md) | None; documentation only | Repository contents inspected; documentation checks recorded below | Approved for all phases; verify incrementally |
| Agent/state/conditional paths | [Agent workflow](architecture/agent-workflow.md) | None | Documentation checks recorded below | Contracts remain proposals |
| Threat/SQL/tenancy boundaries | [Security model](architecture/security-model.md) | None | Documentation checks recorded below | Controls not implemented or independently audited |
| Decision records | [Runtime](decisions/0001-modular-monolith-and-runtime.md), [SQL/isolation](decisions/0002-sql-and-source-isolation.md), [Evidence/evaluation](decisions/0003-evidence-catalog-and-evaluation.md) | None | Documentation checks recorded below | Accepted; controls still require implementation |
| Feature tracker | This file | None | Documentation checks recorded below | Update on every implementation milestone |

Phase 0 documentation checks executed: PowerShell recursively checked all seven Markdown
files for existing local link targets, balanced code fences and ASCII content;
all passed. The README had no diff at that point. Mermaid source was reviewed
structurally, not rendered. Current implementation evidence follows.

## Phase 1 increment: initial local evidence

The local limitations below are historical. The subsequent cloud acceptance
section records the actual passing migration/worker/Compose result.

| Area | Actual files | Tests added / executed | Result and known limitations |
|---|---|---|---|
| Workspace/config | [Python manifest](../pyproject.toml), [Python lock](../uv.lock), [frontend manifest](../frontend/package.json), [frontend lock](../frontend/package-lock.json), [.env template](../.env.example) | Backend settings tests; Python dependency audit | Supported x64 Python 3.12 environment installed; native ARM driver wheels unavailable. Audit initially found vulnerable pytest 8.4.2; upgraded to 9.2.0 and repeated audit found no known vulnerabilities |
| API/contracts | [Application](../backend/app/main.py), [contracts](../backend/app/schemas/common.py), [platform route](../backend/app/api/v1/platform.py), [OpenAPI](api/openapi.json), [generated TS](../frontend/src/services/api.generated.ts) | [Foundation tests](../backend/tests/test_foundation.py) | Typed platform/live/readiness endpoints only; no auth or analytics endpoints |
| Logs/health | [Logging](../backend/app/observability/logging.py), [request context](../backend/app/middleware/request_context.py), [health service](../backend/app/services/health.py) | [Health regressions](../backend/tests/test_health.py), log/input/correlation tests | Live smoke exposed raw asyncpg auth exception returning 500; fixed to sanitized 503 and added regressions. Temporary service verified live/proxied responses |
| Persistence/worker | [Models](../backend/app/models/system.py), [migration](../backend/migrations/versions/0001_system_jobs.py), [job service](../backend/app/services/system_jobs.py), [outbox](../backend/app/workers/outbox.py), [task](../backend/app/workers/tasks.py), [worker smoke](../infrastructure/scripts/verify_worker.py) | [SQLite logic tests](../backend/tests/test_outbox.py) pass; [PostgreSQL test](../backend/tests/test_postgres.py) skipped without authorized disposable DB | No real migration, locking or Redis/Celery delivery result observed; internal idempotent smoke jobs only, not analytical execution. Broker catastrophic-loss reconciliation outstanding |
| Frontend | [Overview](../frontend/src/App.tsx), [API service](../frontend/src/services/platform.ts), [theme](../frontend/src/styles.css), [button](../frontend/src/components/ui/button.tsx), [preferences](../frontend/src/stores/preferences.ts) | [UI tests](../frontend/tests/App.test.tsx) and [CSP test](../frontend/tests/security.test.ts) | 4 tests pass, tsc/ESLint/build pass; live HTTP and API proxy work. No browser visual/a11y audit or Playwright suite yet |
| Deployment/CI | [Compose](../docker-compose.yml), [Docker assets](../infrastructure/docker/), [workflow](../.github/workflows/ci.yml), [deployment limits](deployment/foundation.md) | YAML structure parsed; container/service CI authored but not executed here | Docker unavailable. No claim that images build, Compose boots, PostgreSQL migrations execute or remote CI passes |

Executed checks for this increment:

- `uv run --no-sync ruff check backend ai_engine infrastructure\scripts`
  and formatting check: passed.
- `uv run --no-sync mypy`: passed with strict checking of application modules.
- `uv run --no-sync pytest -q`: **16 passed, 1 skipped**;
  PostgreSQL integration test is explicitly skipped, not passed.
- Frontend typecheck, lint, Vitest and production build: passed; 4 tests.
- `pip-audit --skip-editable`: no known vulnerabilities after the pytest update;
  the local editable product itself is not a published dependency advisory target.
- npm production dependency audit: **blocked** by the configured package proxy's
  HTTP 429 advisory endpoint; no clean frontend audit result claimed.
- Live temporary API + Vite smoke: HTML 200, genuine proxied platform/liveness,
  source execution disabled, dependency readiness 503. Services stopped afterward.
- Python/TypeScript API generation and hash-pinned Docker requirements export
  executed. Docker commands and real broker worker smoke are not executed.

Initial direct PyPI CDN TLS failures were resolved with the environment's working
enterprise package mirror and x64 Python. This is no longer a backend unit-test
blocker. A PostgreSQL listener rejected the synthetic smoke credentials; it was
not treated as an authorized test database and no schema changes were attempted.
Needed to clear the integration gate: a Docker-capable environment or authorized
disposable PostgreSQL/Redis services, then execute migrations, real outbox/worker
smoke, integration tests and Compose startup checks. Do not stack tenancy/security
claims on an unverified persistence foundation.

## Codespaces and push-time CI increment

The user selected a reliable low-cost development workflow. Added
[devcontainer JSON](../.devcontainer/devcontainer.json),
[development Compose](../.devcontainer/docker-compose.yml),
[development image](../.devcontainer/Dockerfile) and
[post-create setup](../.devcontainer/setup.sh). The workspace uses Python 3.12,
Node 22 and pinned uv; PostgreSQL and Redis have health checks and no published
database/broker ports. The synthetic development password is not a production
credential. Frontend/API forwarding must remain private.

The [README](../README.md) includes branch selection, post-create behavior,
API/frontend startup, actual integration verification commands, cost/auto-stop
guidance and explicit cloud-run limitations. The existing
[push/PR workflow](../.github/workflows/ci.yml) now also validates the development
Compose configuration. [Deployment limits](deployment/foundation.md) explain why
this is not production hosting.

Executed: parsed devcontainer JSON and both Compose/workflow YAML documents;
checked workspace service/dependency references, expected forwarded app ports,
absence of published database/broker ports and local Markdown links. Repeated
frontend typecheck, lint and all 4 tests passed. No Codespace was created, no
Actions workflow was run, no container was built and no branch was pushed.
Those configuration checks alone did not clear the Phase 1 integration gate;
the actual run below subsequently did.

## Actual Phase 1 cloud acceptance

The branch was pushed to its existing origin after checking the owner's included
private-repository Actions allowance. Only standard Ubuntu runners were used,
with a combined 40-minute timeout ceiling per workflow, caches disabled and no
uploaded artifacts. No account billing, repository visibility or app-port
visibility setting was changed. `main` stayed at its initial revision.

The [first run](https://github.com/om306316/QueryPilot/actions/runs/47326932022)
passed PostgreSQL migration/drift checking, real Redis/Celery/outbox completion,
and full Docker Compose boot/readiness, but **failed** the production npm audit
on the Zod advisory GHSA-mrhx-c7xc-m3w5. Upgraded Zod to patched v4.6.7 and
repeated frontend type/tests/build rather than suppressing the advisory.

The [patched acceptance run](https://github.com/om306316/QueryPilot/actions/runs/47327908856)
at `5b2df147c3074d2d25cba4d92e06b4cc271dfa89` completed with all three jobs
successful. Observed results:

- Alembic `upgrade head` and `check`: passed; no new upgrade operations.
- Backend: **17 passed**, including the actual PostgreSQL test (no skip).
- Real committed outbox -> Redis -> Celery -> PostgreSQL smoke: passed.
- Docker Compose config, image build, full startup and proxied readiness: passed,
  returning `status: ready`; cleanup completed.
- Frontend typecheck/lint/tests/build and generated-contract drift: passed;
  **4 tests passed**.
- Python advisory scan and production npm audit: passed; npm reported zero
  vulnerabilities.

The billing API reported zero net Actions charges after execution. This is
observed usage, not a promise of unlimited future private CI. No Codespace or
paid resource was provisioned. The repository remains private: public release
is held for the unresolved privacy decision about pre-existing non-noreply
commit identity metadata; no secret values or personal addresses are recorded
here and no history was rewritten. Secret-scan documentation detections were
classified as schema-prose false positives, and repository metadata/log exports
had no secret findings.

## Phase 2 first increment: tenant kernel

Added [tenant entities](../backend/app/models/tenancy.py),
[migration](../backend/migrations/versions/0002_tenant_kernel.py),
[server-only identity/RBAC primitives](../backend/app/security/authorization.py),
[transaction-local tenant scope](../backend/app/security/tenant_scope.py),
[organization repository](../backend/app/repositories/organizations.py) and
[append-only audit repository](../backend/app/repositories/audit.py).
The migration forces RLS on organizations, memberships and audit, enforces a
same-organization audit-actor composite FK, and prohibits audit mutation with a
database trigger. User identities remain global. No HTTP identity resolver or
client-supplied tenant-header authentication was introduced.

[Authorization tests](../backend/tests/test_authorization.py) run locally.
[PostgreSQL adversarial tests](../backend/tests/test_tenant_postgres.py) exercise
missing context, cross-tenant raw reads/writes, composite actor ownership,
append-only audit, database-derived roles/revocation and pooled-connection reuse
under a non-owner, non-superuser, non-BYPASSRLS role. They require a disposable
database with test-only role-creation privileges. This capability belongs to the
test/migration account, never the future API runtime role.

Local checkpoint: strict typing/lint pass; **25 tests pass and 5 PostgreSQL
integration tests skip** without an authorized local test database.
Actual [tenant-kernel acceptance](https://github.com/om306316/QueryPilot/actions/runs/47330006091)
passed at `efe11cb6dc6e08f3467b56bce4358eb22de51a7c`: **30 backend tests**
(no skips), migration/drift checks, real Redis/Celery delivery, frontend and
Compose startup all passed. The preceding run passed the four adversarial tenant
tests but exposed an Alembic path-separator deprecation in the pre-existing
migration-head test; `path_separator = os` resolves it without suppressing warnings.
Authentication HTTP endpoints/CSRF, API keys, invitations, public onboarding, rate limits,
runtime least-privilege role provisioning and tenant APIs are **not implemented**.
The development Compose owner role still bypasses RLS; policy existence is not a
claim that the application's complete tenancy boundary is ready.

## Phase 2 second increment: internal session lifecycle

Added [Argon2id primitives](../backend/app/security/passwords.py),
[session models](../backend/app/models/authentication.py),
[migration](../backend/migrations/versions/0003_session_lifecycle.py), and
[internal session service](../backend/app/security/sessions.py). Password input
is bounded to 15-128 Unicode characters, never silently trimmed/normalized.
The RFC 9106 memory-constrained profile uses 64 MiB, three iterations and four
lanes; deployment-specific latency/concurrency tuning is still required.

Session secrets contain 256 random bits; only SHA-256 digests are persisted.
Access lasts at most 15 minutes; session families have a non-sliding 30-day
absolute expiry. Refresh consumes the previous token and invalidates its access
token. A PostgreSQL family-row lock serializes refreshes; a reused refresh token
revokes the entire family, including a concurrent winner. The service owns its
transaction so replay denial cannot accidentally roll back revocation. Live
membership checks apply at issue/authenticate/refresh; detecting a disabled
membership persistently revokes that family. Explicit logout and user-wide
revocation are internal operations. Returned identity must still be reauthorized
in each tenant-data transaction.

Authentication tables are deliberately global bootstrap state with a composite
membership FK, not protected by a tenant context that is not established yet.
They must only be reachable through the trusted authentication adapter, never
generic tenant CRUD. No HTTP endpoints or client-supplied identity assertions
are accepted. Spent tokens are retained for replay detection; bounded cleanup
after family expiry and retention policy is not implemented.

[Password tests](../backend/tests/test_passwords.py) pass locally.
[Session integration tests](../backend/tests/test_session_postgres.py) cover
restricted-role rotation, hashed storage, concurrent replay, durable family
revocation, expiry, logout, disabled memberships and cross-family separation.
Shared synthetic database setup lives in
[tenant_database.py](../backend/tests/tenant_database.py). Local checks pass:
**29 tests passed, 8 PostgreSQL tests skipped**; typing/lint pass and dependency
audit is clean. Actual
[session-lifecycle acceptance](https://github.com/om306316/QueryPilot/actions/runs/47331194003)
passed at `dda5553999a79f4891cafbb405aaff50f50e1221`: **37 backend tests passed**
without skips, including restricted-role concurrent replay and durable
revocation. Migration/drift, Redis/Celery delivery, frontend and full Compose
startup all passed; dependency audits were clean. The repository remained
private, `main` stayed at its initial revision, and the post-run billing API
reported zero net Actions charges. No Codespace or paid service was provisioned.
Credential persistence, credential-to-identity adapter, registration/login,
cookies/CSRF, anti-enumeration/abuse controls and verification/recovery remain
unimplemented; this is not a publicly usable authentication system.

## Phase 2 third increment: development-only credential HTTP adapter

Added [local credentials](../backend/app/security/local_auth.py),
[auth routes](../backend/app/api/v1/auth.py),
[schemas](../backend/app/schemas/auth.py),
[runtime-role guard](../backend/app/security/runtime_role.py),
[Redis throttling](../backend/app/security/rate_limits.py) and
[credential migration](../backend/migrations/versions/0004_local_credentials.py).
Registration atomically creates identity/credential/organization/admin/session.
Login does not accept a user identity or trust an organization selector;
membership and user authentication revision are rechecked. Disabling a global
identity also blocks tenant access. Short-lived access and rotating refresh
secrets are delivered only through HttpOnly cookies.

Authentication defaults off, rejects production enablement, requires exact
Origin plus CSRF for mutations, and fails closed if Redis throttling fails.
HTTPS uses Secure `__Host-` cookies; non-Secure development is loopback-only.
Startup rejects owner/owner-member, superuser, BYPASSRLS, CREATEROLE and CREATEDB
roles. Compose can use a separate runtime URL while retaining the migration
owner for migration/smoke work. See the [development setup](deployment/local-auth.md).
This is manual development provisioning, not production identity automation.

Updated generated OpenAPI/TypeScript contracts and hash-pinned image requirements.
[Guard tests](../backend/tests/test_auth_guards.py), configuration tests and local
checks pass: **36 tests passed, 10 integration tests skipped**, strict typing and
dependency audit clean. New
[PostgreSQL HTTP tests](../backend/tests/test_local_auth_postgres.py) and
[Redis concurrency test](../backend/tests/test_rate_limit_redis.py) passed actual
[credential HTTP acceptance](https://github.com/om306316/QueryPilot/actions/runs/47334194471)
at `e47eb6cd8ed71baba5b82e361d9c378e7aa161a0`: **46 backend tests passed**
without skips, migration/drift, Redis/Celery delivery, frontend and Compose all
passed. Public registration, verification/recovery, invitations, auth-action
audit wiring and API keys remain unimplemented.

## Phase 2 connected development account UI

Added [account screen](../frontend/src/components/Account.tsx),
[typed cookie/CSRF client](../frontend/src/services/auth.ts),
[account tests](../frontend/tests/Account.test.tsx) and
[Chromium acceptance](../frontend/e2e/authentication.spec.ts).
The UI queries server-side runtime availability, validates forms through React
Hook Form/Zod, displays actual identity/role/organization and handles disabled,
pending, denied and unavailable states explicitly. Tokens remain HttpOnly;
refresh is manual, single-flight per tab and never automatically retried.
Identity checks are cancelled before replacing cached session state, and
authentication mutations disable competing form actions.

Local checks: **8 frontend tests passed**, frontend typing/lint/build and
production dependency audit passed. Backend checks remain **36 passed / 10 local
integration skips**. CI now provisions a separate synthetic non-owner API role,
starts the real Compose API with development auth enabled, installs Chromium
and exercises registration/cookie metadata/renewal/logout/login without public
ports, caches or artifact uploads. Actual execution of this new browser gate is
no longer pending:
[actual Chromium acceptance](https://github.com/om306316/QueryPilot/actions/runs/47336104867)
at `1cdcc641f71c5fa3c0baaeb59bfe82f9d0696c9f` passed the real browser flow, all
**46 backend tests** and **8 frontend tests**, migration/drift, worker delivery,
Compose and dependency audits. No public application ports were exposed.

## Phase 2 authentication audit and organization previews

Added [transactional authentication audit](../backend/app/security/auth_audit.py)
for registration/login/session creation, refresh, replay denial, known-session
denial and logout. Audit stores fixed action/outcome plus principal/resource IDs;
it has no freeform password/token/email payload. The audit insert shares the
session transaction; insert failure rolls back issuance. Unknown-account failures
cannot be attributed to an organization actor; global abuse/security-event
telemetry remains follow-up work. Account-wide self-revocation audit is added
in the later increment below; delegated/global-admin revocation is not exposed.

Added [organization routes](../backend/app/api/v1/organizations.py) and
[typed response schemas](../backend/app/schemas/organization.py). The current
organization is derived only from the verified cookie. Member/audit previews are
admin-only, capped at 25 and carry `has_more`; they are not complete pagination
or management APIs. Tests cover ignored tenant headers, live role changes,
admin/viewer denial, bounded audit shape and transactional audit failure.

Immutable audit is never deleted by test cleanup. Its synthetic actor identities
remain in the explicitly disposable PostgreSQL test database until container
disposal; sessions and temporary role grants are cleaned up. This is intentional,
not a blanket audit-trigger bypass. Local checks pass: strict typing/lint,
**36 backend tests passed / 11 integration skips**. Real audit/organization
integration acceptance
[passed](https://github.com/om306316/QueryPilot/actions/runs/47338065704) at
`ba97fc1efb4a4a40cffbf1ee978080eed7d5ed02`: **47 backend tests passed** with no
skips, including persisted audit, audit-failure rollback, role/header boundaries
and the 25-row preview limit; all jobs and the existing Chromium flow passed.

## Phase 2 connected organization administration previews

Added [organization UI](../frontend/src/components/Organization.tsx),
[runtime-validated organization client](../frontend/src/services/organization.ts),
shared response metadata schema and
[organization tests](../frontend/tests/Organization.test.tsx). Admin member/audit
requests are gated on current server-derived identity and role; server permission
denials are displayed as errors, never empty successful lists. Preview warnings
remain visible when older events/more members exist.

Account identity transitions now cancel and remove all `tenant`-prefixed query
caches before replacing identity, preventing cross-account cached previews.
Keys also include user and organization IDs. Account tests verify cache removal.
The Chromium test now navigates real organization/audit views and checks the
registration/refresh actions. Local **11 frontend tests**, typing/lint/build
pass. [Extended organization acceptance](https://github.com/om306316/QueryPilot/actions/runs/47339433247)
at `2bbc3e8a1fd94307d58e9a782b88a5ce85203d3b` passed all jobs, **47 backend
tests**, **11 frontend tests** and the actual Chromium organization/audit flow.

## Phase 2 membership access administration

Added [transactional membership service](../backend/app/security/memberships.py)
and revision-checked `PATCH /api/v1/organizations/current/members/{id}`.
Only a current administrator can change a same-tenant membership; mutations
reuse Origin/CSRF checks and fail-closed Redis throttling. Conflicting revisions
or removal of the last enabled administrator return 409. Organization row locks
serialize membership changes and session issuance; reauthorization occurs after
the lock. Future membership/invitation writers must use this same lock.
Disabling a member revokes that user's sessions only in this organization;
reenabling does not revive revoked families. Audit insertion, membership update
and revocation share one transaction.

The connected access editor submits the observed revision without retries,
surfaces conflicts/uncertain outcomes and resets tenant caches after rechecking
identity. The API role needs narrowly scoped column UPDATE grants, documented
in the development setup and configured for disposable CI identities.
New tests exercise concurrent last-admin changes, revision conflicts,
cross-tenant denial, scoped revocation, issue/disable races and audit-failure
rollback; the HTTP and Chromium flows now exercise the mutation boundary.
[Actual membership acceptance](https://github.com/om306316/QueryPilot/actions/runs/47341620845)
at `8aa731eda31ebbff910da9dedb4d965c87ea82b1` passed all jobs,
**54 backend tests**, **13 frontend tests** and Chromium last-admin rejection
followed by the existing account/audit lifecycle. PostgreSQL verified concurrent
last-admin preservation, session-issuance races, audit rollback and scoped revocation.
Invitations, full pagination, global-user administration, denied-action security
telemetry and production onboarding remain incomplete.

## Phase 2 bounded expired-session maintenance

Added [maintenance service](../backend/app/services/session_retention.py),
[bounded CLI](../infrastructure/scripts/prune_sessions.py),
[expiry index migration](../backend/migrations/versions/0005_session_retention.py)
and a disposable PostgreSQL test. Maintenance removes only absolutely expired
families and cascaded token digests; live/revoked but unexpired families retain
their replay history. Audit and actor records remain untouched.
Each batch has a 1,000-family maximum, skips locked rows and applies a 30-second
statement deadline. The CLI has a 100-batch maximum and reports only counts,
not identities or digests. No scheduler is installed; operator retention policy
and dedicated production maintenance provisioning remain pending.
Local checks pass: strict typing/lint, **39 backend tests / 16 integration skips**,
and CLI help. Actual migration/drift, retention integration and CLI acceptance
[passed in Actions](https://github.com/om306316/QueryPilot/actions/runs/47342669052)
at `e4587ebeb13fb8eb6fe37b1b8093f28f7025614c`: **55 backend tests**,
migration/drift, indexed skip-locked deletion/replay/audit preservation, and the
actual CLI invocation passed. The CLI found zero expired families after test
cleanup; the integration test exercised actual deletion. Frontend and Chromium
also passed.

## Phase 2 audited account-wide self-revocation

Added `POST /api/v1/auth/logout-all` and an account UI action using the existing
Origin/CSRF/throttle contract. The target user comes only from the verified
access cookie; no user or tenant selector is accepted. A user-row lock precedes
reauthorization, revision increment, family revocation and an
`auth.sessions.revoked` audit event. The revision invalidates stale identities
and closes concurrent-issuance races even if an old-revision family escapes the
bulk update. The transaction has a 15-second statement deadline; audit failure
rolls back both invalidation and family changes.

The audit event identifies the actual requesting user's membership in the
requesting organization and targets that user's UUID. It represents the global
self-service action; it does not fabricate an event under each other
organization's actor context. This is not an administrator API for another user.
Only the auth-revision column receives new runtime UPDATE privileges.
The browser action clears cookies and tenant caches after confirmed success,
has no automatic retry and exposes failures explicitly. New tests cover
cross-organization invalidation, unrelated-user survival, audit rollback and
concurrent issuance. The extended Chromium flow replays the old synthetic
cookie after account-wide sign-out.
[Initial acceptance](https://github.com/om306316/QueryPilot/actions/runs/47343973087)
at `be4ca6631c950b9c720bd9dfed9ac0171fee45dd` passed **56 backend tests** and
**14 frontend tests**, migration/drift, maintenance and worker checks. Chromium
stopped at an ambiguous `Sign out` locator after the new button was added;
the selector now uses an exact accessible name.
[Corrected acceptance](https://github.com/om306316/QueryPilot/actions/runs/47346191703)
passed at `6ce765f864c4cd9d03116f06786f0c1896ee3572`, including old-cookie
replay denial after account-wide sign-out and the password lifecycle below.

## Phase 2 current-password-backed replacement

Added `POST /api/v1/auth/password` with secret-typed current/new password fields,
the existing password policy and Origin/CSRF/throttle controls. Argon2 verification
and replacement hashing run off-thread under the existing bounded capacity,
before opening the mutation transaction. User-row locking and fresh tenant
authorization precede global revision/family invalidation. The credential update
compares the verified hash to the current stored hash so stale proof cannot
overwrite a concurrent replacement. Both audit events, credential replacement
and session invalidation share one transaction.

The account form requires the current password, warns about all-device sign-out,
clears credentials/caches/cookies only on confirmed success and exposes denial
or uncertain outcomes without automatic retries. Runtime grants add UPDATE only
for credential hash/change timestamp. Tests cover wrong proof, invalid policy,
CSRF, early and final-audit failure rollback, old-password rejection and fresh
login. Chromium now exercises the entire replacement/login boundary and the
corrected exact sign-out locator. Local strict typing/lint/build and **16 frontend
tests** pass; backend checks pass **39 tests / 18 explicit integration skips**.
[Actual acceptance](https://github.com/om306316/QueryPilot/actions/runs/47346191703)
at `6ce765f864c4cd9d03116f06786f0c1896ee3572` passed **57 backend tests**
without skips, **16 frontend tests**, actual migration/drift/maintenance/worker/
Compose and Chromium replacement → old-password denial → new-password login.
This is not account recovery or email verification; those delivery/identity
proofing workflows and production onboarding remain incomplete.

## Phase 3 offline source endpoint admission

Added [network admission guard](../backend/app/connectors/network.py) and
[focused tests](../backend/tests/test_source_network.py). Admission requires an
operator-owned exact hostname/port allowlist and a bounded trusted resolver
snapshot; it canonicalizes ASCII DNS names and literal IPs, rejects mixed
public/private answers, private/link-local/loopback/documentation/multicast/
reserved addresses, Azure's platform endpoint, mapped/6to4/Teredo IPv6 and
zone identifiers. Empty/oversized snapshots, socket paths, DSN fragments and
ambiguous endpoints fail closed. No supplied hostname/address appears in errors.

Local strict typing/lint and **75 backend tests pass / 18 integration tests skip**
without the explicitly configured disposable services. This is an offline
boundary only: it does not resolve DNS, connect to a source, verify TLS, encrypt
credentials or enforce database privileges/tenant rows. A future isolated
connector must obtain the snapshot from a bounded trusted resolver, pin these
exact addresses without a second DNS lookup, verify the original canonical TLS
hostname and apply network egress controls. No source-execution API is enabled
and no DNS-rebinding/driver integration acceptance is claimed.

[Actual cloud acceptance](https://github.com/om306316/QueryPilot/actions/runs/47348792041)
at `498127b3e3f273d24b339abe3f26e1be9bb00ce9` passed all backend, frontend and
container jobs, including the offline corpus and existing Chromium lifecycle.

## Phase 2 scoped API-key increment

Added [credential model](../backend/app/models/api_keys.py),
[migration 0006](../backend/migrations/versions/0006_api_keys.py),
[transaction-owning service](../backend/app/security/api_keys.py),
[typed routes](../backend/app/api/v1/api_keys.py) and
[PostgreSQL/HTTP regressions](../backend/tests/test_api_keys_postgres.py).
The development adapter now supports bounded, digest-only, expiring read keys,
once-only issuance, creator-only revision-checked rotation, administrator
revocation and atomic lifecycle audit. Forced RLS and a composite creator FK
protect tenant ownership. Runtime grants are updated consistently in CI, test
fixtures and [operator setup](deployment/local-auth.md).

Bearer authority intersects live role and key scopes even for administrators.
Every tenant transaction checks the key's current revision, expiry/revocation
and creator revision. Scoped identities cannot mint unrestricted sessions or
globally revoke credentials. Membership disable permanently revokes only its
organization's keys; logout-all/password replacement invalidate user revisions
globally. Mixed bearer/access-cookie requests fail closed. No key-management UI,
source/query scope or production onboarding is claimed.

Local format/lint/mypy, regenerated OpenAPI/TypeScript, backend tests
(**82 passed / 23 integration skips**), frontend typecheck/lint/build and
**16 frontend tests** pass. New PostgreSQL/HTTP tests cannot run locally without
the authorized disposable services. The SQLite outbox logic
fixture now creates only its two relevant tables, not PostgreSQL-only identity
tables; no tenancy/credential SQLite fallback was added.

[Actual API acceptance](https://github.com/om306316/QueryPilot/actions/runs/47352071570)
at `e6313d3c628d5693926a70d8a66194f77bec71b8` passed **105 backend tests with
no skips**, **16 frontend tests**, actual migration/drift, Redis/worker/Compose
and the existing Chromium account lifecycle. PostgreSQL additionally exercised
scope ceilings, live role/user revision, cached identity invalidation, once-only
HTTP responses, rotation/conflicts, expiry, tenant/FK/RLS boundaries, the exact
100-key cap and audit-failure rollback.

The connected administration increment adds
[key controls](../frontend/src/components/APIKeys.tsx),
[runtime-validated client](../frontend/src/services/apiKeys.ts) and
[focused UI tests](../frontend/tests/APIKeys.test.tsx). Secret-bearing mutations
use direct calls, not TanStack Query/MutationCache; disclosure is component-local
and disappears on dismissal, the next mutation or unmount. The list stores only
validated metadata and explicitly avoids implying that listed keys remain usable.
Account/password warnings disclose global key invalidation. The expanded
Chromium flow honors a real 429 Retry-After rather than weakening throttling.
[Actual connected acceptance](https://github.com/om306316/QueryPilot/actions/runs/47385775628)
at `8decde2f7525ab4b485287dd14703b80bcab47b8` passed every job: **105 backend
tests**, **20 frontend tests**, actual migration/drift/Redis/worker/Compose and
expanded Chromium issuance, dismissal/reload, scope denial, rotation/old-secret
invalidation and revocation. The browser honored the real mutation-rate window;
no limit was bypassed or raised. Trace/screenshots/video remain disabled.
The frontend build emits its default chunk-size advisory (~504 kB minified
entry); runtime performance and code-splitting work are not claimed.

## Phase 3 offline credential envelope foundation

Added [credential envelope primitives](../backend/app/connectors/credentials.py),
[focused tests](../backend/tests/test_source_credentials.py) and
[explicit operator boundaries](deployment/source-credentials.md). Standard
AES-256-GCM uses a fresh data key/nonce per payload; context binds tenant, source
and immutable credential version, including authenticated wrapped-key metadata.
The payload cap is exactly 16,384 bytes. Wrap/unwrap capabilities are separate
interfaces. The explicit local keyring supports bounded rotation/retirement and
rejects production mode; it is not configured in application startup.

Tests exercise randomization/round-trip, all context components, metadata/data
tampering, same-key alias substitution, wrapped-key swapping, exact bounds,
rotation/retirement/wrong keys and invalid configuration. Local formatting/lint,
strict mypy and **100 backend tests pass / 23 integration tests skip**.
The initial selected cryptography 48.0.1 had reported advisories; it was not
committed. Raised the manifest floor and resolved **50.0.2**, regenerated both
locks including hash-pinned Docker requirements, and reran `pip-audit` with
**no known vulnerabilities**.

At `697517ca87759f7761ef91897beb1cd01eb55760`,
[actual cloud acceptance](https://github.com/om306316/QueryPilot/actions/runs/47388185404)
passed all jobs: **123 backend tests**, **20 frontend tests**, actual
migration/drift/Redis/worker/Compose and expanded Chromium lifecycle.
No credential HTTP endpoint, runtime provider, KMS authorization,
pool rotation or source connection is enabled; no production at-rest encryption
claim is made. Phase 2's remaining identity/grant work also remains incomplete.

## Phase 3 internal source credential persistence

Added [source/credential models](../backend/app/models/sources.py),
[migration 0007](../backend/migrations/versions/0007_source_credentials.py),
[internal service](../backend/app/services/source_credentials.py),
[typed input tests](../backend/tests/test_source_registration.py) and
[PostgreSQL acceptance tests](../backend/tests/test_source_store_postgres.py).
The service registers explicitly unverified PostgreSQL metadata, encrypts secret
username/password payloads, and atomically rotates credential versions or
tombstones a source with expected revisions and audit. Registration/rotation
requires current administrator authority; scoped read keys cannot escalate.

Forced RLS, same-tenant creator/source/version FKs and a mandatory deferred
current-version pointer enforce ownership. Encrypted versions are immutable,
including against owner UPDATE/DELETE/TRUNCATE. Quotas bound total sources
(including revoked) to 50 per organization and versions to 20 per source.
The wrapping writer can insert but cannot SELECT ciphertext; API/browser roles
receive no new source grants. No HTTP, decrypt, DNS or connection path is enabled.
Registration only canonicalizes/allowlists configuration, not current DNS.
The [source credential boundary notes](deployment/source-credentials.md) document
this distinction and remaining KMS, runner, retention and pool-fencing work.

Local format/lint/mypy, generated OpenAPI consistency and **118 backend tests**
pass, with **27 explicit service-integration skips**. Four new PostgreSQL tests
cover actual encrypted storage, write-only writer grants, tenant/composite/RLS
boundaries, immutability, atomic audit/provider rollback, concurrent rotation,
exact quotas and revocation. Local execution requires the configured disposable
services; the observed cloud result follows.

At `6120f3ff60e0f57b758d98ecdc20987ae2b5d1e3`,
[actual source-store acceptance](https://github.com/om306316/QueryPilot/actions/runs/47393537690)
passed all backend, frontend and container jobs, including the new migration,
schema drift, actual PostgreSQL storage/rotation/immutability/quotas and
the existing Redis/worker/Compose/Chromium lifecycle: **145 backend tests**,
**20 frontend tests**, one expanded Chromium flow.

## Phase 4 initial offline SQL admission

Added [whole-AST admission](../ai_engine/sql/admission.py),
[focused adversarial tests](../ai_engine/tests/test_sql_admission.py),
[PostgreSQL output acceptance](../backend/tests/test_sql_admission_postgres.py)
and [supported-subset boundaries](architecture/sql-admission.md).
The intentionally narrow PostgreSQL policy accepts only a single trusted
schema-qualified base relation, explicit grant-filtered columns, vetted
operators/aggregates and typed named bindings. Unknown nodes/arguments, all
other query shapes, system catalogs, unsafe functions, hidden-column references,
literal data and missing/extra bindings fail closed.

Canonical quoted output preserves PostgreSQL identifier case semantics,
parameter separation and a smaller existing row limit. Source text, bindings
and AST complexity have explicit bounds. SQLGlot is pinned to **30.35.0**;
unsupported-command fallback rejects before its raw-SQL logger can run.
Both dependency locks and hash-pinned Docker requirements are updated.
Strict mypy now includes the AI package as well as backend application code.
Local format/lint/mypy, **220 backend/AI tests pass / 28 integration skips** and
dependency audit has no known vulnerabilities.

At `a8c6b130089f5af71eed57f6fcbc462672b6ca15`,
[actual SQL admission acceptance](https://github.com/om306316/QueryPilot/actions/runs/47396008136)
passed all jobs: **248 backend/AI tests with no skips**, **20 frontend tests**,
migration/drift/Redis/worker/Compose and the expanded Chromium flow.
PostgreSQL executed the generated, schema-qualified canonical SQL with real
named bindings under a SELECT-only/read-only role. Grouped results, deterministic
row capping, unquoted-name case folding and independent engine write denial
were observed against the disposable synthetic schema.

The return status is deliberately `requires_execution_gates`, never approved.
No SQL HTTP endpoint, customer connection or analytics execution is enabled.
Live catalog/grants, joins/CTE lineage, source type/object trust, execution
artifact integrity/expiry, binding digest, cost review, source isolation,
timeouts/cancellation and result-resource gates remain incomplete.

## Feature tracker

For rows marked **Not implemented**: **Files changed: none for the feature; tests added:
none; tests executed: none.** Their next-action column names planned acceptance
work, not completed tests. Implementation has not begun for those rows;
additional blocking dependencies are called out where material.

| Phase | Feature | Status | Known issue / next action |
|---|---|---|---|
| 1 | Python/frontend workspace and lockfiles | Implemented | Dependency installs and local checks observed; container reproducibility gate remains separate |
| 1 | FastAPI application and typed OpenAPI contracts | Implemented | Foundation endpoints only; generated contracts, unit and live HTTP checks |
| 1 | React shell, routing, themes and accessibility | Partially implemented | Shell/type/build and 4 tests pass; visual/accessibility/browser acceptance remains |
| 1 | Validated environment configuration/redaction | Implemented | Required secret URLs, exact CORS and safe response/log regression tests |
| 1 | PostgreSQL, SQLAlchemy and Alembic | Implemented | Actual migration/drift/PostgreSQL checks passed in linked acceptance run |
| 1 | Redis, Celery, outbox and worker smoke path | Implemented | Actual broker delivery/idempotent smoke passed; analytical execution is separate |
| 1 | Docker Compose, Dockerfiles and Nginx | Implemented | Actual image build/startup/proxied readiness and cleanup passed |
| 1 | Structured logs, correlation and health/readiness | Implemented | Typed API tests and live dependency-failure 503; worker readiness separate |
| 1 | GitHub Actions lint/test/type/build/scan pipeline | Implemented | Actual all-job acceptance run passed, including both dependency audits |
| 1 | Codespaces devcontainer and cloud development workflow | Partially implemented | JSON/Compose references checked; actual Codespace creation/setup and integrations not executed |
| 2 | Registration, login, verification and recovery | Partially implemented | Development credential HTTP adapter passed real PostgreSQL gate; verification/recovery/public onboarding absent |
| 2 | Session rotation, refresh, logout and CSRF | Partially implemented | Lifecycle, password replacement, global revocation and maintenance verified; recovery/retention scheduling outstanding |
| 2 | Organizations, invitations and memberships | Partially implemented | Scoped previews and audited membership controls passed PostgreSQL/Chromium; invitations absent |
| 2 | RBAC and explicit source/report grants | Partially implemented | Organization/member/audit checks and explicit revision-fenced source grants passed PostgreSQL/Chromium; report/object/column grants absent |
| 2 | Tenant RLS, composite FKs and worker isolation | Partially implemented | Kernel policies/restricted-role tests passed real PostgreSQL; API/worker isolation not complete |
| 2 | API key lifecycle and scopes | Partially implemented | Read-only lifecycle, live capability ceiling and connected UI passed real PostgreSQL/Chromium; source/query scopes await those APIs |
| 2 | Audit trail, rate limiting, CORS and safe headers | Partially implemented | Auth throttling and transactional auth action audit verified; global security telemetry absent |
| 3 | PostgreSQL connector and pooling | Partially implemented | Internal IP-pinned TLS passed actual acceptance; bounded metadata reader added; runtime connector, complete isolation verification and pooling absent |
| 3 | MySQL connector and cancellation capability | Not implemented | Engine-specific timeout/privilege tests required |
| 3 | Credential encryption, rotation and network policy | Partially implemented | Encrypted development HTTP/UI passed PostgreSQL/Chromium; internal pinned TLS case passed, production KMS/IAM, runner wiring and egress remain open |
| 3 | Connection testing and atomic schema discovery | Partially implemented | Bounded inspection, immutable publication and explicit filtered metadata policy accepted; no connected discovery workflow or runtime connection test |
| 3 | Table/column/index/key metadata and relationship graph | Not implemented | Separate inferred candidates from verified joins |
| 3 | Bounded CSV import and isolated managed tables | Not implemented | Validate files, staging cleanup and tenant separation |
| 4 | Approved semantic metric registry and ownership | Partially implemented | Immutable source/catalog-bound drafts and separate approvals accepted; production lifecycle and management UI absent |
| 4 | Authorized context selection and schema retrieval | Not implemented | Start lexical/relationship baseline and measure Recall@K |
| 4 | Typed query planning and SQL generation | Partially implemented | Deterministic approved-metric compiler and independent query-policy checks passed actual PostgreSQL/reference acceptance; no runtime executor |
| 4 | SQLGlot AST/lineage/function validation | Partially implemented | Narrow offline PostgreSQL single-table corpus implemented; live catalog/grants, broader lineage and execution gates absent |
| 4 | Cost/risk report and artifact-bound approval | Not implemented | Define/test per-dialect estimates and fail-closed unknowns |
| 4 | Read-only execution, caps, pagination and history | Not implemented | Verify rows/bytes/cells/deadlines under failure |
| 4 | Cancellation, leases and uncertain-execution recovery | Not implemented | Never blindly replay a dispatched query |
| 5 | Configurable LLM providers and structured outputs | Not implemented | Real data egress requires source/operator approval |
| 5 | LangGraph nodes, checkpointing and bounded repair | Not implemented | Test every conditional and terminal transition |
| 5 | Clarification, confidence review and unsupported paths | Not implemented | No invented metric definitions or model confidence guarantees |
| 5 | Persistent conversations and analytical follow-ups | Not implemented | Reauthorize on resume; handle concurrent revisions |
| 5 | Result validation and deterministic numerical analysis | Partially implemented | Offline demo ledger/allocation and explicit calendar-window primitives added; actual result provenance/completeness/claim gates absent |
| 5 | Claim evidence, answer verification and chart specs | Not implemented | Reject unsupported numbers/citations and causal overstatement |
| 6 | Authentication and organization onboarding UI | Partially implemented | Development account UI and real Chromium flow pass; broader onboarding absent |
| 6 | Dashboard, usage and recent activity | Not implemented | No synthetic data presented as live usage |
| 6 | Database/schema browser and semantic management | Partially implemented | Synthetic credential and eligibility administration passed PostgreSQL/Chromium; discovery/catalog/semantic browser absent |
| 6 | Analyst workspace, plan, SQL, results and progress | Not implemented | Real backend E2E including clarification/cancel/approval |
| 6 | Recharts visualizations and data inspection | Not implemented | Compatible types only; actual results and units |
| 6 | CSV/HTML report export and report sharing | Not implemented | Formula-safe exports, authorization and expiry tests |
| 6 | Searchable query/conversation history and reopen | Not implemented | Show historical freshness and pinned versions |
| 6 | Users/roles/permissions/audit/settings UI | Partially implemented | Member/audit previews and revision-checked access editing verified; broader settings/grants absent |
| 6 | Evaluation dashboard | Not implemented | Distinguish not run/unavailable from a measured zero |
| 7 | Deterministic e-commerce seed and anomaly manifest | Implemented (development fixture) | Versioned synthetic rows/manifest and isolated operator initialization passed actual PostgreSQL acceptance; no runtime connection |
| 7 | >=100 reference-backed benchmark cases | Not implemented | Include ten requested demos, safety and ambiguity cases |
| 7 | Evaluation runner and prompt/model comparisons | Not implemented | Pin manifests; independent references; no sole LLM judge |
| 7 | Retrieval/SQL/answer quality and cost metrics | Not implemented | Define denominators; preserve unknown measurements |
| 7 | OpenTelemetry, Prometheus and operational views | Not implemented | Trace full lifecycle without sensitive content/high-cardinality labels |
| 8 | Security hardening and adversarial integration suite | Not implemented | Covers source/control-plane boundaries and prompt injection |
| 8 | Load/performance, fault, shutdown and restore tests | Not implemented | Actual measurements and recovery evidence required |
| 8 | Production deployment, secrets and runbooks | Not implemented | Hosting, identity, KMS, residency/retention decisions open |
| 8 | Professional README, contribution guide and license | Not implemented | No screenshots/results exist; owner must choose license |
| 8 | Final demo, limitations and measured evaluation report | Not implemented | Document failures honestly; do not claim readiness without evidence |
| Later | Optional pgvector/embedding retrieval | Not implemented | Add only if evaluated baseline warrants it |
| Later | Forecasting and causal inference | Not implemented | Initially classified as unsupported; separate method/evaluation approval |
| Later | Enterprise SSO/OIDC provider integration | Not implemented | Interface planned; deployment/provider selection pending |

## Connected source-management increment: local acceptance

Added `backend/app/api/v1/sources.py`, `backend/app/schemas/sources.py`,
explicit settings/startup gates and safe platform availability. Registration,
inventory, revision-checked replacement and revocation reuse the encrypted
transactional service with live administrator authorization and mutation
safeguards. Production/default-off activation fails closed; no source is connected.
Updated generated OpenAPI/TypeScript contracts.

Added `frontend/src/services/sources.ts`, `Sources.tsx` and
`SourceCredentialForm.tsx`, navigation and six focused component cases.
Secret-bearing requests bypass QueryCache/MutationCache; inputs clear on
submission, failures remain failures and uncertain mutations never auto-retry.
Source states remain explicitly unverified/revoked.

Local checks: Ruff format/check, mypy (62 files), pytest (**232 passed,
29 integration skips**), frontend typecheck/lint (**26 tests passed**) and
production build passed. Existing upstream annotation/chunk-size advisories
remain; no performance claim. PostgreSQL HTTP tests and extended Chromium
registration/replacement/revocation await actual private Actions acceptance.
CI provisions only synthetic wrapping material and writer-only source grants.

Actual acceptance subsequently passed for commit `4ac1972` in
[run 47399185337](https://github.com/om306316/QueryPilot/actions/runs/47399185337):
**261 backend/AI tests**, **26 frontend tests**, migration/drift, Redis/worker,
dependency audits, default-off Compose startup and gated Chromium registration,
replacement and revocation. No actual source connection occurred. The observed
Compose/browser gate verified optional-key pass-through and real metadata-only
HTTP behavior; those checks are no longer pending.

Runtime key handling is synthetic development only, not KMS/IAM separation.
Source grants, DNS/driver pinning, TLS, read-only/row-isolation verification,
discovery and analytical execution are still absent.

## Internal PostgreSQL transport increment: local acceptance

Added `backend/app/connectors/postgres_transport.py`, offline resolver/driver
tests and a disposable TLS integration case. Each combined connection resolves
after allowlisting, rejects mixed/disallowed answers, pins one IP with original
hostname verification, requires an explicit CA/SCRAM/channel binding and applies
bounded read-only defaults. Failures are sanitized and never automatically
retried; context exit closes the connection.

Local Ruff/mypy passed; targeted address/transport tests: **43 passed,
1 real-TLS integration skip**. Full local backend/AI run: **239 passed,
30 integration skips**. No customer-source or external network was contacted.
CI now configures only its disposable PostgreSQL TLS fixture; real hostname,
trust, environment-isolation and read-only-default acceptance is pending.
Initial real-TLS run `47400764383` exposed that libpq treats `service=""` as
an empty-named service lookup rather than disabling profiles. Removed that
invalid option; ambient `PG*` configuration now rejects before invoking the
driver, without mutating process environment. Added regression cases; a new
actual acceptance run is required before claiming working TLS transport.
Run `47401946542` then exposed a fixture issue: `docker exec` did not keep stdin
open, so the SQL heredoc was never applied despite the process exiting zero.
The fixture now uses `-i` and explicitly waits for and asserts `SHOW ssl = on`.
No TLS bypass or relaxed source network policy was added.
Run `47403042809` then passed the actual TLS/IP/hostname/read-only checks but
failed its negative-trust fixture because the uv-managed interpreter has no
default CA file path. The negative case now generates a separate synthetic CA
instead of assuming a platform root-bundle path. Full acceptance remains pending.
See [transport limitations](architecture/postgres-transport.md): no runtime
connector, role/row-isolation verification, pools or query authorization exists.

## Explicit source eligibility grants: local increment

Added migration `0008_source_grants`, forced tenant RLS/composite source/member
ownership, `SourceGrantService`, typed metadata HTTP contracts and gated
administrator grant endpoints. Catalog/query scopes are independent; even
administrators need explicit source-use grants, and viewers cannot receive
query eligibility. Scoped keys remain denied. Mutations pin observed grant,
membership and source revisions and audit atomically under the organization lock.
Source/member changes invalidate old grants without revival on reenable.

Added five actual-PostgreSQL cases covering lifecycle, revision invalidation,
tenant/FK/RLS/key ceilings, audit rollback, concurrent issuance and the exact
1,000-record bound, plus expanded source HTTP acceptance. These integration
cases are skipped locally until a real migrated PostgreSQL environment is
available; cloud acceptance is pending. No report grants, catalog access or query
execution is implemented by this backend increment.
Local Ruff format/check and mypy (65 files) passed; backend/AI **244 passed,
35 integration skips**. OpenAPI/TypeScript regeneration and frontend typecheck
passed. The corrected synthetic negative-trust fixture also awaits this run.
See [grant semantics and limitations](architecture/source-grants.md).
Actual run `47404591031` passed the corrected real TLS test, migration/drift,
Compose and existing Chromium gates, but overall acceptance failed two test
integration mistakes: the new key-ceiling case called the wrong existing method
name, and a prior credential-store assertion enumerated all source actions after
the grant action was added. Both test call sites were corrected without weakening
authorization. The grant increment remains pending full rerun.

Connected grant administration now adds `SourceGrants.tsx`, typed/runtime-validated
source client methods, six focused component cases and an expanded Chromium flow.
It uses actual bounded member previews and observed revision triples, distinguishes
stored/stale/disabled flags from effective authorization, and never retries
mutations automatically. Browser acceptance includes a real grant, invalidation
after credential replacement and explicit revocation. These new UI/browser
checks remain pending execution at this point.
Initial local UI run passed typecheck/lint/build and 30/31 component cases; an
existing multi-step source test hit its five-second deadline under shared-host
load. Replaced character-by-character fixture typing with real paste input
events rather than increasing global deadlines. Added disabled-setting
preservation coverage; focused rerun is pending.

## Verified source-grant and pinned-TLS acceptance

Commit `4791fa0338056a58c113e649143c4c6c4fdea3e1` passed every job in
[run 47407816056](https://github.com/om306316/QueryPilot/actions/runs/47407816056):
**279 backend/AI tests**, **32 frontend tests**, migration/drift, Redis/worker,
dependency audits, real disposable PostgreSQL TLS and Compose/Chromium.
The browser created a grant, observed stale eligibility after credential
replacement and disabled it using the actual revision triple.

This supersedes the pending checks above. Local focused source/eligibility UI
rerun passed all **12 cases** after using paste input events; no deadline or
authorization check was relaxed. The repository remains private, main/history
unchanged and no PR/paid resource/public application port was created.
The latest billing snapshot reported Actions compute fully discounted/net zero,
not an unlimited allowance. No runtime source connection, catalog, analytical
query or model call was enabled.

## Approved demo ledger calculations: accepted increment

Added `ai_engine/analytics/allocation.py` and `ledger.py` plus 44 focused cases.
Discounted historical line values round half-up; payment/refund magnitudes use
exact largest-remainder cent allocation with item-ID ties. Recognition uses
aware half-open periods, capture/refund status, distinct captured-order AOV and
an undefined zero denominator. Integer/rational calculations avoid float and
ambient Decimal-context drift; duplicate IDs and unsupported/bounded inputs deny.

Focused local cases passed (**44**); mypy covered **70 files**. Final Ruff
format/check and full backend/AI regression passed (**288 passed, 35 integration
skips**). This is offline approved demo
semantics only, not a seed, metric registry, result provenance/completeness proof,
SQL/agent execution, customer metric interpretation or causal analysis.
See [supported subset and evidence boundary](architecture/demo-ledger.md).
Commit `40a932f0724151739c2e13b92599ead6a7301c34` passed actual private Actions
[47413577222](https://github.com/om306316/QueryPilot/actions/runs/47413577222):
**323 backend/AI cases**, **32 frontend cases**, migrations/drift, Redis/worker,
real TLS transport, Compose and Chromium. This supersedes the pending local
gate. The pre-push billing snapshot showed included compute fully discounted,
net zero; no billing/visibility/main/PR change was made.

## Synthetic commerce fixture: implementation increment

Added versioned, frozen-clock synthetic commerce generation and a canonical
content hash/anomaly manifest in `ai_engine/demo/commerce.py`. Five business
tables cover seasonal volumes, a precisely decomposable March capture decline,
multiple captures and line items, discounts, free/canceled/failed/pending orders,
cross-period capture/refund recognition, nullable segments and acquisition/
non-purchasing customers. All identities are synthetic.

`ai_engine/demo/postgres.py` and the explicit `infrastructure/scripts/seed_demo.py`
operator command initialize only a new empty `querypilot_demo_*` database in
development/test. There is no control-URL fallback, automatic seed, overwrite,
role credential provisioning, source connection or application execution path.
Atomic schema/data/manifest creation, concurrency serialization, safe errors and
PUBLIC permission revocation are covered by focused cases, including independent
PostgreSQL reference SQL. Ruff and mypy (**76 files**) pass; full local backend/AI
regression passes **303 cases**, with **43 integration skips**. Fifteen new
offline/CLI cases pass; the eight new PostgreSQL cases require the actual
disposable Actions service. Actual all-job cloud acceptance is still pending.
See [setup, exact goldens and limitations](deployment/synthetic-demo.md).

First actual run
[47416577899](https://github.com/om306316/QueryPilot/actions/runs/47416577899)
exposed a product-insert placeholder mismatch (six placeholders for five product
fields). The affected seed transaction failed rather than partially committing;
corrected the insert to the approved five-column product schema. The same
PostgreSQL acceptance cases will be rerun; this failure is not acceptance.
The next run
[47417278251](https://github.com/om306316/QueryPilot/actions/runs/47417278251)
exposed the same manual-arity defect for order items. Replaced all hand-counted
insert placeholders with the driver's identifier/placeholder composition,
deriving both explicit column names and parameter count from the same immutable
record fields. This removes the duplicated source of arity drift for every
business table; acceptance remains pending.

### Actual fixture acceptance

Commit `e2ab99eb2b0a3de1a4b3e675d9747c76653fa7cb` passed all jobs in
[47417982643](https://github.com/om306316/QueryPilot/actions/runs/47417982643).
Observed results: **346 backend/AI cases**, **32 frontend cases**, migrations/
drift, Redis/worker, dependency audits, real TLS, Compose and Chromium. The eight
new PostgreSQL cases passed, including every loaded row, independent capture/net/
region references, join fan-out, ungranted/SELECT-only permission denials, refusal
to replace existing data, rollback of schema/data/ACL changes, concurrent
initialization and the real CLI with a non-default seed.

This supersedes the pending gates/failures above. The default fixture hash and
documented anomaly goldens were not changed to make the tests pass. Verification
also confirmed the repository is private and main remains
`0101047b3f516c4a525c9c9efb64d3b1c8ad317d`. Included compute was net zero at
each push. No PR, production/customer source, model egress, paid provision or
public application port was created.

## Explicit calendar planning: implementation increment

Added `ai_engine/analytics/calendar.py` and focused cases for the approved
six-complete-month default with an explicit aware reference clock and IANA
organization timezone. UTC-bound half-open month windows handle leap/year
boundaries, non-hour offsets and DST. Naive/imaginary/overflowing references,
unsupported counts/timezones and nonexistent/repeated local month-boundary
midnights reject rather than infer an offset or fallback timezone. No live clock
or implicit machine timezone is consulted.

Cases bind the resulting windows to independent goldens from the synthetic
payment ledger and exercise historical Cairo/Havana midnight transitions. This
is an offline helper only: persisted/versioned planning, timezone settings,
cohort/inactivity planning and analytical execution are still absent. All **32**
focused cases pass locally, along with full backend/AI regression (**335 passed,
43 integration skips**), Ruff and mypy (**78 files**). The strict type check
required explicit Decimal-valued monetary goldens rather than integer tuples;
no numerical expectations changed. Actual cloud acceptance remains pending.

### Actual calendar acceptance

Commit `2108322b50ad4871d76ec16d3ab832ad33cc11a5` passed all jobs in
[47419953630](https://github.com/om306316/QueryPilot/actions/runs/47419953630):
**378 backend/AI cases**, **32 frontend cases**, migrations/drift, Redis/worker,
dependency audits, real TLS, Compose and Chromium. This supersedes the pending
calendar gate above. Included compute remained net zero in the observed usage
snapshot; it is not an unlimited allowance. No analytical execution was enabled.

## Internal source catalog discovery: implementation increment

Added `backend/app/connectors/postgres_catalog.py`, an explicit-selection
metadata-only PostgreSQL 17 primitive. It applies necessary restricted-reader/
physical-session checks, rejects views/inheritance/owner/write/MAINTAIN access,
and bounds repeatable-read/read-only catalog inspection. Typed output includes
columns, PK order and only selected-scope FK links with their validation flags.
No samples/comments/stats values, source connection/decryption route, trusted
catalog publication, logical object/column grants or SQL execution are enabled.

Reused the isolated synthetic database fixture through
`backend/tests/demo_database.py`. Focused offline and actual PostgreSQL cases cover
selection/metadata limits, sanitized errors, static parameter binding, composite/
dropped-column key positions, restricted identity/permission checks and explicit
rejection. All **32 offline cases** pass locally; full backend/AI regression
passes **367 cases**, with **53 integration skips**. Ruff and mypy (**79 files**)
pass. The ten new actual PostgreSQL cases and complete cloud acceptance remain
pending. See the
[supported subset and remaining boundaries](architecture/postgres-catalog.md).

### Actual metadata-reader acceptance

Commit `2acd7761de6738c65abc8d5a3bed29021a846ecc` passed every job in
[47423151253](https://github.com/om306316/QueryPilot/actions/runs/47423151253).
Observed results: **420 backend/AI cases**, **32 frontend cases**, migrations/
drift, Redis/worker, dependency audits, real TLS, Compose and Chromium. All ten
new PostgreSQL cases passed against the isolated synthetic source and an actual
separate login reader. Composite/dropped-column key positions, selected-only FK
edges and owner/SET ROLE/write/MAINTAIN/ungranted/view/inheritance/wide-table
denials were observed. Offline cases verify exact 32-table/512-column/2,048-total/
128-FK ceilings and reject oversized inventories without partial returns.

This supersedes the pending metadata-reader gate above. It does not publish a
trusted catalog, prove source row policy or enable runtime connections/queries.
Private visibility and unchanged main were rechecked; no PR or paid resource was
created, and each code-push compute snapshot was net zero.

## Canonical schema documents: implementation increment

Added `backend/app/connectors/catalog_document.py` to strictly validate discovered
metadata before future immutable publication. It shares inventory/name limits
with discovery, verifies the full selected PK/FK graph, preserves physical/key
order, produces canonical versioned ASCII JSON and a SHA-256 content digest,
and bounds the actual escaped payload to one MiB. Strict decode rejects
corruption, coercion, unknown/duplicate/noncanonical fields and invalid graph
structure without echoing input. The payload is excluded from wrapper repr.

This is not a signature, source proof, authorized SQL catalog or publication
service. Tenant/source/credential revision binding, atomic version/head storage,
logical grants and execution remain absent. Tests cover exact byte boundaries
with non-ASCII expansion and both encode/decode validation. All 31 codec cases
pass locally; full backend/AI regression passes **398 cases / 53 integration
skips**. Ruff and mypy (80 files) pass.
See [format and trust boundary](architecture/catalog-document.md).

Actual private Actions
[47426293433](https://github.com/om306316/QueryPilot/actions/runs/47426293433)
passed every job at `47b94ac40f5a92bac8ff20887b3dabc024262895`: **451 backend/AI
cases, 32 frontend cases**, migrations/drift, Redis/worker, actual source TLS,
Compose and Chromium. Repository visibility remains private and main remains
`0101047b3f516c4a525c9c9efb64d3b1c8ad317d`. The pre-push Actions usage snapshot
was net zero within the verified included allowance; no billing or provisioning
change was made.

## Immutable schema publication: implementation increment

Added `models/schema_catalog.py`, migration `0009_schema_versions`, internal
`services/schema_catalog.py` and focused offline/actual-PostgreSQL cases. Tenant
RLS/composite source/credential/member ownership, immutable bytes, database
SHA-256/byte checks and a monotonic same-source head preserve complete versions.
A 20-lifetime-version ceiling fails closed without eviction. Publication
revalidates the full eligibility fence and expected catalog revision, requires
live administration plus explicit catalog eligibility, and atomically inserts,
advances and audits. Shared source authorization now supports a caller-owned
transaction instead of opening a nested competing session.

No source connection, unwrap, job, endpoint, API-role grant or raw metadata read
is added. Source revision does not change just because metadata is published.
Storage and an unkeyed digest are not producer proof, row-isolation proof,
object/column authorization or SQL execution approval. All seven offline cases
pass; full local backend/AI regression passes **405 cases / 67 integration
skips**. Ruff and mypy (82 files) pass; OpenAPI is unchanged.
See [storage boundary and limitations](architecture/schema-publication.md).

Actual private Actions
[47429073367](https://github.com/om306316/QueryPilot/actions/runs/47429073367)
passed every job at `7dbaec7ab9fbcc626ffaace07d2e4bcc652bf6f2`: **472 backend/AI
cases**, including the fourteen new PostgreSQL cases; **32 frontend cases**;
migration/drift; Redis/worker; actual source TLS; Compose and Chromium. The exact
one-MiB document, twenty-version ceiling, one-winner concurrency and audit rollback
were exercised against real PostgreSQL. Repository remains private and main
remains `0101047b3f516c4a525c9c9efb64d3b1c8ad317d`; the pre-push included-usage
snapshot was net zero. No PR, billing change or paid resource was created.

## Object/column metadata policy: implementation increment

Added `security/catalog_columns.py`, `models/column_policy.py`, migration
`0010_column_policies` and internal `services/column_policy.py`. A strict bounded
canonical relation/column selection is bound to the exact current catalog and
target source-eligibility revision. Policy requires live administrative
management and explicit actor/target source eligibility; neither administrator
status, catalog/query scope nor old approval implicitly widens access.
Composite FKs and forced RLS preserve tenant/source/member/scope ownership.

The metadata reader reauthorizes, rejects stale bindings, filters objects and
columns, suppresses incomplete keys/relationships and omits FK constraint labels.
Read and mutation audit failures fail closed. Explicit revocation works even
when the stored selection is corrupt. Catalog refresh (including identical
content), credential/member changes and eligibility reenable require explicit
policy reapproval. No route, API-role grant, connection, SQL-authority conversion,
row-isolation proof or query runner is introduced.

All **27 offline cases** pass. Full local backend/AI regression passes **432
cases / 78 integration skips**; Ruff and mypy (85 files) pass and OpenAPI is
unchanged. See [policy semantics and limitations](architecture/catalog-columns.md).

Initial actual run
[47432279673](https://github.com/om306316/QueryPilot/actions/runs/47432279673)
passed frontend/Compose/Chromium and **509 backend/AI cases**, including the new
policy cases, but failed the existing history TRUNCATE test: the new policy FK
blocked PostgreSQL's preflight before the expected immutable trigger. The test
now explicitly includes the dependent policy table and its test-only TRUNCATE
privilege so it still proves the trigger, not merely an FK/permission error.
No production constraint or immutability guard was relaxed. Full rerun pending.

The corrected actual private Actions
[47433046845](https://github.com/om306316/QueryPilot/actions/runs/47433046845)
passed every job at `e7181c84f77dfea91108d0f19a7c207a94ab1b38`: **510 backend/AI
cases**, including the eleven new PostgreSQL policy cases, **32 frontend cases**,
migration/drift, Redis/worker, actual source TLS, Compose and Chromium. The
immutability test now reaches and verifies the trigger despite the new FK.
Repository remains private and main remains
`0101047b3f516c4a525c9c9efb64d3b1c8ad317d`; each pre-push usage snapshot was
net zero within the verified included allowance. No billing, paid provisioning,
PR or public application exposure was introduced.

## Phase 4 independent increment: bounded structured model providers

Added internal `ai_engine/providers/{contracts,settings,chat}.py` and synthetic
mocked-transport cases in `ai_engine/tests/test_providers.py`. A generic
provider-neutral contract separates typed requests, strict structured output,
known/unknown token usage and sanitized failures. OpenAI and Azure OpenAI routing
uses explicit operator environment configuration; the default is disabled.
HTTPX is promoted from dev-only to runtime without a version upgrade or new
lockfile dependencies. Docker's hash-pinned runtime export includes HTTPX and its
previously dev-only dependencies; image installation now checks the installed
dependency graph with `pip check`. `.env.example` explicitly keeps model access disabled.

The adapter separates instructions from untrusted input, checks strict nested
schemas, bounds UTF-8 request/raw response bytes, requests a finite output-token
maximum and rejects duplicate/nonfinite JSON, unsafe tools, refusals, incomplete
outputs and invalid accounting. It performs no retries, redirects, provider
fallback or ambient-proxy routing. Deadline/cancellation close response contexts;
unknown usage is never represented as zero.

This is a library boundary, not a connected AI analyst: no live provider calls,
model credentials, agent graph, application integration, tenant budget,
authorized metadata egress, source execution or factual-answer guarantee.
See [contract and remaining prerequisites](architecture/model-providers.md).
All **53 mocked cases** pass. Full local regression passes **485 cases / 78
integration skips**, Ruff formatting/checks and mypy (90 files) pass, dependency
audit reports no known vulnerabilities, and OpenAPI is unchanged. Actual private
Actions acceptance is recorded below; no live OpenAI/Azure compatibility is claimed.

Actual private Actions
[47437067379](https://github.com/om306316/QueryPilot/actions/runs/47437067379)
passed every job at `9644b8ec511d0b3fdc2783b8dfa50b1febdf7358`: **563 backend/AI
cases**, **32 frontend cases**, migrations/drift, Redis/worker, actual source TLS,
hash-pinned Docker installation with `pip check`, Compose and Chromium. Model
tests remain entirely mocked. The pre-push usage snapshot was net zero with
gross standard-Linux usage 6.54 inside the verified included allowance.
Repository remains private and main remains
`0101047b3f516c4a525c9c9efb64d3b1c8ad317d`; no PR or paid model call was made.

## Phase 4 independent increment: bounded internal LangGraph intake

Added `ai_engine/intake/{contracts,prompts,workflow}.py` and synthetic cases in
`ai_engine/tests/test_intake.py`. Actual LangGraph nodes classify, extract and
bind a strict semantic candidate to caller-supplied metric revisions, shared
currency/allowed dimensions and deterministic frozen-clock calendar periods.
Conditional edges reject mutation classifications, stop unsupported forecasts
and request clarification for missing/unsupported semantics. No model content
is converted to executable or authorized SQL.

The graph has at most two calls, shared deadline and reported-token quota, known
versus unknown usage, cancellation propagation and isolated per-run state. A
fresh context and explicit disabled tracing prevent ambient callbacks/LangSmith
configuration from exporting prompt state. LangGraph is now a real runtime
dependency; LangSmith is declared directly only for explicit tracing suppression.
The dependency audit reports no known vulnerabilities.

The current scope is explicitly internal and unpersisted: no tenant jobs,
checkpoints/leases, resume, schema retrieval, application endpoints, source
access, model configuration or live analytics is enabled. Model classification
is not an authorization boundary and fake-provider tests do not establish
semantic accuracy. See [implemented boundary](architecture/intent-intake.md).
All **41 focused cases** pass, including the actual adapter/mocked-wire
composition. Full local regression passes **526 cases / 78 integration skips**;
Ruff formatting/checks and mypy (95 files) pass, dependency audit reports no
known vulnerabilities, OpenAPI is unchanged and the hash-pinned Docker runtime
export is regenerated.

Actual private Actions
[47439859790](https://github.com/om306316/QueryPilot/actions/runs/47439859790)
passed every job at `f70b2d80dab9e81820cc2070bde5e649541ec1d5`: **604 backend/AI
cases**, **32 frontend cases**, migrations/drift, Redis/worker, actual source TLS,
hash-pinned Docker installation with `pip check`, Compose and Chromium. The
pre-push Linux-usage snapshot was gross=discount 6.582 and net zero inside the
verified included allowance. Repository remains private and main remains
`0101047b3f516c4a525c9c9efb64d3b1c8ad317d`. No hosted tracing client, live model,
analytical endpoint or new paid resource was enabled.

## Phase 4 independent increment: bounded EXPLAIN estimate assessment

Added `ai_engine/sql/explain.py`, synthetic cases in
`ai_engine/tests/test_explain.py` and an actual plain-EXPLAIN wire case in
`ai_engine/tests/test_demo_postgres.py`. The offline parser bounds UTF-8 JSON
bytes/depth, plan nodes/depth and numeric representation; rejects duplicate,
missing, nonfinite, unsupported or executed-plan data; and retains only exact
numeric estimates and input identity, not query/source text.

Explicit validated policy assesses root planner cost, maximum node cardinality
and estimated rows-times-width. Soft threshold crossings require review, hard
crossings reject, and child work estimates are not hidden by a root LIMIT.
Assessments contain actual policy values and are deliberately not execution
approvals, timing/memory promises or proof of plan/SQL/source binding.

All **55 offline cases** pass; the new actual PostgreSQL case skips locally
without an authorized disposable service. Full local regression passes **581
cases / 79 integration skips**; Ruff formatting/checks and mypy (97 files) pass
and OpenAPI is unchanged. Actual private Actions acceptance is recorded below. See
[policy, bounds and remaining gates](architecture/explain-estimates.md).
No source connection, SQL dispatcher, application endpoint or approval flow
is enabled by this increment.

Actual private Actions
[47441742266](https://github.com/om306316/QueryPilot/actions/runs/47441742266)
passed every job at `29e61642b21f42435fccbcd131722503541109ac`: **660 backend/AI
cases**, including the new actual plain-EXPLAIN PostgreSQL wire case, **32 frontend
cases**, migrations/drift, Redis/worker, actual source TLS, pip-checked Docker,
Compose and Chromium. The pre-push Linux-usage snapshot was gross=discount 6.624,
net zero inside the verified included allowance. Main remains
`0101047b3f516c4a525c9c9efb64d3b1c8ad317d`; no analytical dispatch or paid resource
was enabled.

## Phase 4 prerequisite: protected internal question storage

Added `backend/app/security/analysis_questions.py`,
`backend/app/models/analysis_questions.py`,
`backend/app/services/analysis_questions.py` and migration
`0011_analysis_questions.py`. User-authored questions use the existing envelope
cryptography with separate wrap/unwrap capabilities and domain-separated
organization/owner/question/creation-time binding. Forced owner+tenant RLS,
immutable records, bounded slots and transactional create/read audits are
implemented without HTTP routes, runtime grants or model/source execution.

The temporary cap is **100 lifetime questions per membership**, not renewable
storage or production retention. No purge, rotation, durable analysis job,
worker or API-key analysis scope is implemented. See
[scope and limitations](architecture/analysis-questions.md).

Focused codec cases cover canonical byte limits, private validation errors,
context substitution and cross-purpose envelopes. PostgreSQL cases cover
restricted write/read roles, same-organization and foreign-owner denial,
transaction/pool context isolation, live identity checks, audit rollback,
concurrent slots, capacity and actual database constraints/triggers.
All **17 offline cases** pass. Full local regression passes **598 cases / 98
integration skips**, including the 19 new PostgreSQL cases that require the
disposable cloud database. Ruff formatting/checks and mypy (100 files) pass;
OpenAPI is unchanged.

Actual private Actions
[47444358191](https://github.com/om306316/QueryPilot/actions/runs/47444358191)
passed every job at `de1d08908ab07de75713648a3389b2b567308e02`: **696 backend/AI
cases**, including all 19 new restricted-role PostgreSQL cases, **32 frontend
cases**, migrations/drift, Redis/worker, actual source TLS, pip-checked Docker,
Compose and Chromium. The pre-push Linux snapshot was gross=discount 6.666,
net zero within the verified included allowance. Repository privacy and main's
`0101047b3f516c4a525c9c9efb64d3b1c8ad317d` were rechecked unchanged.

## Phase 4 prerequisite: immutable analysis-request registration

Added `backend/app/models/analysis_requests.py`,
`backend/app/services/analysis_requests.py`, migration
`0012_analysis_requests.py` and 19 actual PostgreSQL cases in
`backend/tests/test_analysis_requests_postgres.py`. Registration is idempotent
per owned question, captures live identity revisions, and commits a metadata-only
audit atomically. Owner/tenant RLS, exact composite question ownership, positive
revisions and statement-level immutability are enforced in the database.
Replays reauthenticate but never renew captured authority. The service has no
unwrap, broker, model, source or execution capability.

The existing question TRUNCATE guard test explicitly includes its newly
referencing request table, so it reaches the immutable trigger rather than
mistaking a foreign-key error for the guard. Full local regression passes
**598 cases / 117 integration skips**; Ruff formatting/checks and mypy
(102 files) pass; OpenAPI is unchanged. These registrations are not
queued/executable jobs or persistent LangGraph state.

Actual private Actions
[47445830800](https://github.com/om306316/QueryPilot/actions/runs/47445830800)
passed every job at `50589578dfffd74a64e52777df4074fb062be5f2`: **715 backend/AI
cases**, including all 19 new registration cases, **32 frontend cases**,
migrations/drift, Redis/worker, actual TLS, pip-checked Docker, Compose and
Chromium. The pre-push Linux snapshot was gross=discount 6.708, net zero
within the verified included allowance. Main and repository privacy remain
unchanged. No application model/source dispatch or analytical worker is enabled.

Additional failure-path acceptance adds seven real PostgreSQL cases: deferred
audit rejection at commit for question create/read/request registration,
caller cancellation after audit flush, and real five-second cryptographic
deadlines with dependency cancellation. This closes the distinction between
a mocked pre-commit audit failure and actual commit/rollback behavior.
Local regression passes **598 cases / 124 integration skips**, with Ruff and
mypy (102 files) passing.

Actual private Actions
[47446953450](https://github.com/om306316/QueryPilot/actions/runs/47446953450)
passed every job at `d346e617469d2003596150e46dae5931353ef5c5`: **722 backend/AI
cases**, including the seven real commit/cancellation/deadline cases,
**32 frontend cases**, migrations/drift, Redis/worker, actual TLS, pip-checked
Docker, Compose and Chromium. The pre-push Linux snapshot was gross=discount
6.756, net zero within the verified included allowance. Main and privacy were
rechecked unchanged; no analytical dispatch or paid resource was enabled.

## Phase 4 prerequisite: durable internal job control

Added `backend/app/models/analysis_jobs.py`,
`backend/app/security/analysis_jobs.py`,
`backend/app/services/analysis_jobs.py`, migration `0013_analysis_jobs.py`,
offline policy cases and restricted-role PostgreSQL cases.
One job per owned request captures a database-clock deadline; one opaque lease,
revision CAS and immutable metadata/transition triggers fence state changes.
Live identity snapshots gate enqueue/claim; cancellation requires a distinct
live-lease acknowledgement. Expired running work becomes uncertain, not
automatically retried or reported as cancelled.

No successful finalizer, graph checkpoint, model-attempt ledger, source/model
approval, broker delivery, runtime grant or actual analytical worker is added.
Existing question/request TRUNCATE guard cases include the newly referencing
table so the intended statement triggers are still reached. See
[exact control and remaining boundaries](architecture/analysis-jobs.md).
All **six offline policy cases** pass. Full local regression passes **604 cases
/ 157 integration skips**, including 33 new PostgreSQL cases; Ruff formatting/
checks and mypy (105 files) pass, and OpenAPI is unchanged.
Actual private Actions
[47449563394](https://github.com/om306316/QueryPilot/actions/runs/47449563394)
passed every job at `550866f399a195a8862fd857022939c86226e753`: **761 backend/AI
cases**, including all 33 new actual PostgreSQL cases, **32 frontend cases**,
migrations/drift, Redis/worker, actual TLS, pip-checked Docker, Compose and
Chromium. The pre-push Linux snapshot was gross=discount 6.798, net zero
within the verified included allowance. Main and privacy remain unchanged.
No analytical delivery or external effect was enabled.

## Immediate next milestone and verification gate

All phases are approved; do not ask for routine repeated approval. Continue
Phase 2 by implementing invitations and remaining identity lifecycle work;
independent source-boundary foundations may proceed without enabling connections. Do not expose
this as production onboarding. The earlier tenant/session PostgreSQL gates passed in the
bounded private Actions workflow. Phase 1's environment
blocker is resolved by observed cloud execution. No external customer-source
execution or production-data model calls are authorized by design approval.
## Durable model accounting: verified independent library

Migration `0014_model_attempts`, models/security/services `model_attempts.py`,
immutable job budgets and focused offline/PostgreSQL tests add reservation
idempotency, exact owner/job/lease binding and append-only known/unknown usage.
Pending/unknown usage blocks another reservation; reported overshoot is retained.
Late settlement cannot renew authority. No provider dispatch, egress approval,
issued-effect tracking, successful outcome or worker delivery is enabled.
See [the accounting boundary](architecture/model-accounting.md).

Local acceptance: **622 passed / 184 PostgreSQL skips**, mypy **108 files**,
unchanged generated OpenAPI. The skipped database cases are not acceptance.
Actual private [Actions run 47452414239](https://github.com/om306316/QueryPilot/actions/runs/47452414239)
passed all jobs at `95e83e8b98ee887c52e41a2a809b70e30e74ec2e`: **806 backend/AI
cases**, **32 frontend cases**, actual migration/drift, restricted PostgreSQL
RLS/history/expiry/transaction cases, source TLS fixture, Redis worker,
dependency audits, pip-checked Docker and Compose/Chromium acceptance.
The Linux usage snapshot before push remained fully discounted with zero net
cost and below the verified included-budget guard; metering can lag.
Repository visibility and main were not changed.

## Protected structured intake outcomes: codec, persistence pending

`security/analysis_outcomes.py` reuses envelope encryption with an independent
intake-outcome domain binding exact owner/tenant/job/lease/outcome/creation time.
The strict versioned payload is canonical UTF-8 JSON bounded at 16384 bytes;
authenticated noncanonical, duplicate-key and unsupported documents reject.
Payload repr hides structured content and context repr hides the lease.
`tests/test_analysis_outcomes.py` adds 14 offline cases, including the exact
byte ceiling, identity substitution, equivalent instants and domain separation.
The targeted question/outcome gate passed 31 cases; mypy passed 109 files.
The full local gate passed **636 cases / 184 integration skips**, with unchanged
OpenAPI. Actual [Actions run 47453455253](https://github.com/om306316/QueryPilot/actions/runs/47453455253)
passed every job at `52dba35bdd515c36d533d95cb29d79d29db6a3a6`: **820 backend/AI
cases**, frontend, migration/drift, Redis worker and Compose/Chromium gates.
The pre-push Linux snapshot was fully discounted with zero net cost.

This codec does not persist outputs, prove ledger/evidence agreement or complete
a job. Atomic outcome/audit/finalization, restricted readers and worker delivery
remain unimplemented. It does not add a new KMS or process-isolation boundary.

## Encrypted intake checkpoints: verified independent persistence

Migration `0015_intake_checkpoints`, models/services `analysis_outcomes.py` and
`test_intake_checkpoints_postgres.py` add one immutable encrypted checkpoint per
owned job, exact live producer fencing, frozen ledger agreement, separate
metadata-only writers/readers and atomic audited return. Database guards check
expiry after job-lock acquisition and reject fabricated accounting.
Parent immutability tests include the new referencing table so FK errors cannot
masquerade as trigger acceptance. See [the checkpoint boundary](architecture/intake-checkpoints.md).

Local Ruff/mypy passed (111 files); the regression gate passed **636 cases /
204 PostgreSQL skips**, with unchanged OpenAPI. Actual
[Actions run 47455163748](https://github.com/om306316/QueryPilot/actions/runs/47455163748)
passed every job at `6bd528a70bf36f2bb84390c91aff8f427a9f20dd`: **840 backend/AI
cases**, frontend, migration/drift, restricted PostgreSQL ownership/immutability/
accounting/commit/lock-expiry cases, source TLS fixture, Redis worker, dependency
audits and pip-checked Docker/Compose/Chromium.

The initial run was superseded by workflow concurrency after two acceptance-test
corrections: existing identity revision field names and organization-scoped counts
for the retained-actor fixture. It is not counted as acceptance. Both code pushes
passed the included-allowance guard with fully discounted Linux usage and zero
net cost; metering can lag. Main/private visibility remain unchanged.
No analytical success state, dispatch or graph delivery has been enabled.

## Batched provider policy and irreversible model issue: verified boundary

Migrations `0016_model_policy` / `0017_model_effects`, model/security/service
modules `model_policy.py` / `model_effects.py` implement immutable secret-free
provider profiles, current administrative authority, exact owner question-text
consent, expiration/revocation and one issued marker per unobserved reservation.
Markers do not call a provider or prove remote completion. Question-text scope
does not authorize the existing graph's metric inventory or any source data.
See [the precise policy/effect boundary](architecture/model-policy.md).

Focused offline and PostgreSQL tests cover configuration binding, consent
ownership/replay, stale registrar authority, expiry, commit failure, cancellation,
concurrent issue, observation conflict, forced RLS and immutable history.
Local acceptance passed **652 backend/AI cases / 238 PostgreSQL skips**, Ruff,
mypy **117 files**, unchanged OpenAPI, and frontend typecheck/lint/**32 tests**/build.
Actual [Actions run 47457898479](https://github.com/om306316/QueryPilot/actions/runs/47457898479)
passed every job at `4486115c588619b52759fb8deb8010a045e26604`: **890 backend/AI
cases**, migration/drift, restricted PostgreSQL policy/consent/issued-marker
acceptance, source TLS fixture, Redis worker, dependency audits, frontend and
pip-checked Docker/Compose/Chromium. This was one coherent triggering push.

The pre-push meter showed 1169 included Linux minutes, fully discounted with
zero net cost, above the required 150-minute reserve. Metering can lag; this is
not a guarantee of remaining allowance. Model credential resolution, source/
metadata consent, isolated dispatch and graph delivery remain unimplemented.
CI will validate this coherent batch, not each substep. Before a triggering push,
check the included-minute meter and preserve the coordinator's 150-minute final
acceptance reserve. No paid billing, public release or Codespaces is authorized.

## Batched protected model keys and question-only classification: verified internal boundary

Migration `0018_model_credentials`, the model/security/service `model_credentials.py`
modules and `ProviderProfile.from_settings` add canonical encrypted environment
key versions, exact consented-descriptor binding, current registrar checks,
seven-day/100-slot bounds and immutable one-time resolution with atomic audit.
Separate readers/writers and tenant/owner RLS preserve the existing boundaries.
Parent TRUNCATE tests include the new resolution FK child.

`ai_engine/intake/question_only.py` and `services/question_classifier.py` compose
the protected owner question, durable reservation/issue/resolution, an explicitly
injected structured provider, exact accounting and encrypted stage checkpoint.
The actual adapter is exercised only over synthetic HTTP mock transport.
The pre-dispatch gate rechecks current authority and subtracts monotonic commit
time from the database-derived window. Every successful class is rejected,
unsupported or requires clarification, never an analytical candidate/answer.
Reported input-token overshoot and unknown failed/cancelled usage remain explicit.
See [the implemented boundary and limitations](architecture/model-credentials.md).

New codec/classification offline cases and PostgreSQL tests cover one-time
delivery, sealed-key substitution, role separation, stale registrar, RLS/context
reset, immutable records, concurrent resolution, real/lock-delayed expiry,
deferred commit/cancellation, payload confinement, failed/oversized responses,
late key delivery and slow dispatch commits. The local gate passed **680
backend/AI cases / 282 PostgreSQL skips**, Ruff, strict mypy **123 files** and
unchanged OpenAPI; frontend typecheck/lint/**32 tests**/build passed.
The additional actual-adapter offline regression also passed. Actual
[Actions run 47461099529](https://github.com/om306316/QueryPilot/actions/runs/47461099529)
passed every job at `9c71b0f2ae9505bdac79be7786c049817b3d2002`: **962 backend/AI
cases**, migration/drift, restricted PostgreSQL key/resolution/classification
acceptance, source TLS fixture, Redis worker, dependency audits, frontend and
pip-checked Docker/Compose/Chromium. No superseded or failed run was needed.

This is a coherent codec/registry/resolution/classification batch, not substep
CI pushes. The latest meter showed **1177/2000** included Linux minutes, fully
discounted with zero net cost, preserving the 150-minute reserve; metering can
lag. After acceptance the conservative maximum of observed gross/discount
quantity was 1186 minutes (814 remaining), still zero net cost.
Private visibility and main `0101047b3f516c4a525c9c9efb64d3b1c8ad317d`
were reverified. No billing, visibility, main, PR, live vendor or application-port change.
No default network factory, API/worker delivery, metadata-bearing graph,
clarification lifecycle, SQL execution or analytical completion has been added.

## Batched atomic intake stopping: verified control boundary

Migration `0019_intake_stop`, the job model/security/control helpers and the
opt-in checkpoint writer add terminal `intake_stopped` control metadata.
It requires an agreeing non-candidate checkpoint, current request revisions and
a live exact lease, with database-clock checks after UPDATE row-lock acquisition.
The question-only classifier uses this atomic checkpoint/stop path. Default
persistence-only checkpoint behavior remains unchanged; there is no analytical
success, lease renewal, remote completion claim or automatic continuation.

`test_intake_stop_postgres.py` adds 17 actual-PostgreSQL cases for all permitted
outcome classes, unknown/late usage, no replay/reclaim, original lease expiry,
ownership/cancellation, candidate/missing-checkpoint/ledger bypass, stale
authority after encryption, deferred audit/cancellation rollback, expiry after
checkpoint flush and post-lock expiry. Classifier acceptance expectations now
assert the closed control state. See [job lifecycle](architecture/analysis-jobs.md)
and [checkpoint semantics](architecture/intake-checkpoints.md).

Local Ruff, strict mypy **123 files**, **680 backend/AI passes / 299 PostgreSQL
skips** and unchanged OpenAPI pass. Offline Alembic rendering passes with
synthetic required settings and no database connection; the initial missing-env
render attempt was corrected, not counted as migration execution.
Actual [Actions run 47463212533](https://github.com/om306316/QueryPilot/actions/runs/47463212533)
passed every job at `f294b88b602ba2a3b45a72ac1c35d91765e14051`: **979 backend/AI
cases**, migration/drift, restricted PostgreSQL lifecycle/atomicity/post-lock
expiry tests, TLS fixture, Redis worker, dependency audits, frontend and
pip-checked Docker/Compose/Chromium. This was one coherent triggering push.
The latest meter remains **1186/2000** included Linux minutes, net zero,
preserving the 150-minute reserve. No billing, visibility, main, PR, live vendor,
source SQL, API/worker delivery or public-port change.
After acceptance the included Linux meter showed **1195/2000**, net zero
(805 observed minutes remaining). Private visibility and unchanged main were
reverified. Clarification continuation, source/model metadata consent,
analytical plans/execution/evidence and API/worker delivery remain incomplete.

## Batched internal native metadata composition: verified

`services/catalog_discovery.py`, shared early selection admission in
`connectors/postgres_catalog.py`, the secret-free source resolution audit action
and migration `0020_source_targets` compose exact encrypted source credentials,
immutable targets, fresh source fences, bounded pinned-TLS metadata inspection
and compare-and-swap catalog publication. See
[the implemented boundary](architecture/source-grants.md#internal-metadata-discovery-composition).
No live external source, analytical SQL, model metadata egress, API route or
worker delivery is enabled.

`test_catalog_discovery.py` adds 15 offline codec/admission regressions.
`test_catalog_discovery_postgres.py` covers separate reader/publisher roles,
tenant/identity/grant/revocation denial, envelope/canonical failures,
audit/cancellation rollback, actual deferred commit failures, changes after
secret commit/during discovery, catalog races, timeout sanitization, untrusted
returned metadata and privileged target/revision/revocation bypass.
`test_source_transport_postgres.py` also composes the actual native metadata
port with disposable pinned TLS and the isolated source reader. Only that test
substitutes admitted loopback; production network admission is unchanged.
The existing source FK test now advances revision once so it continues testing
cross-source credential linkage rather than failing at the new revision guard.

The final full local gate passed Ruff, strict mypy **124 files**, **695
backend/AI passes / 333 PostgreSQL skips**, unchanged OpenAPI and frontend
typecheck/lint/**32 tests**/build. Offline migration SQL rendering passed using
synthetic required settings, without a database connection. Import-order lint
failures were fixed locally before the final gate. Actual PostgreSQL/CI
acceptance followed in one coherent triggering push.

Actual [Actions run 47465998539](https://github.com/om306316/QueryPilot/actions/runs/47465998539)
passed every job at `0990a63a144fa7ad768faa8d0f4f34b440774fda`: **1028
backend/AI cases**, migrations/drift, restricted PostgreSQL composition,
actual native metadata over disposable pinned TLS, Redis worker, dependency
audits, frontend and Docker/Compose/Chromium. No failed/retry run was needed.
The maximum observed gross/discount included Linux usage is **1204/2000**,
fully discounted/net zero (796 observed minutes remaining); the 150-minute
reserve is preserved and metering may lag. Private visibility and main
`0101047b3f516c4a525c9c9efb64d3b1c8ad317d` were reverified.
No billing, visibility, main, PR or live vendor/source call changed.

## Batched default-disabled catalog delivery: verified

The new `api/v1/catalogs.py` and `schemas/catalogs.py` expose authenticated,
grant-filtered stored metadata and explicit `catalog.read` column-policy
administration. `core/config.py`, `main.py`, platform contracts, `.env.example`
and Compose add an independent default-off development gate. The runtime role
guard rejects source ciphertext readers as well as privileged owners.
`ColumnPolicyService.revoke` gains an optional exact-scope fence so this API
cannot mutate query-scoped policies; existing internal callers are unchanged.

The `/catalog` React page uses the platform availability gate and live identity,
then a manual source-UUID read. Untrusted metadata renders as text and lives
only in component state; changing the source clears/aborts old output, failed
or corrupt reads do not produce cached/stale success, and there are no automatic
retries or row/SQL/model calls. Typed OpenAPI/TypeScript contracts are regenerated.
See [activation and limitations](architecture/catalog-columns.md#development-metadata-delivery).

Eleven offline cases cover disabled delivery, configuration and strict bounded
input. Three PostgreSQL HTTP/role cases cover filtered reads, explicit scopes,
CSRF, version conflicts, bearer denial, corrupt-store 503 and startup rejection
of privileged/ciphertext roles. Five UI cases cover default-off gating, viewer
reads, text rendering, no metadata caches, clearing, failures and invalid
IDs/response. A connected Chromium case checks the disabled Compose surface.
The backend local gate passes Ruff, strict mypy **126 files**, **706 cases /
336 PostgreSQL skips**. Frontend regenerated types, typecheck/lint/**37 tests**
and production build pass; actual integration acceptance remains pending.
An initial parallel TypeScript generation read the previous OpenAPI before the
backend export finished; serial regeneration fixed the stale contract before
the passing frontend checks. No dependency or production gate was relaxed.

Initial [run 47470052100](https://github.com/om306316/QueryPilot/actions/runs/47470052100)
passed frontend and Compose/Chromium, but backend recorded **1041 passes /
one failure**: the new HTTP test combined a cookie with bearer authorization
and expected 403. The existing ambiguity guard correctly returned 401.
The test now separately asserts mixed-credential 401 and bearer-only catalog
denial 403; no authentication control was weakened.
The coordinator subsequently completed the user's explicitly approved public
visibility change; this session verified the repository is public. Historical
private-minute accounting is no longer the standard public-runner constraint.
No paid runners/resources, customer source/model calls, main changes or PR are
authorized by that visibility change.

Corrected [run 47472642816](https://github.com/om306316/QueryPilot/actions/runs/47472642816)
passed every job at `40213554cd1979a9174ed88dc8560cea9cb5c041`: **1042
backend/AI cases**, **37 frontend cases** and **two connected Chromium cases**,
including the default-disabled catalog screen, migrations/drift, source TLS,
Redis worker, dependency audits and Docker/Compose. The enabled metadata API
was tested over actual PostgreSQL with cookie/CSRF/policy handling; enabled
browser delivery is not yet claimed. `gh run watch` encountered transient TLS
handshake timeouts; direct completed-run/job reads confirmed these results,
not the failed watch call. The existing auth guard remains intact.

## Enabled synthetic catalog browser gate: verified

`infrastructure/scripts/seed_catalog_browser.py` is a disposable CI fixture,
not customer onboarding or discovery. It requires test mode plus explicit
disposable-database confirmation before opening any identity/source service.
It uses real local authentication, source registration, catalog eligibility,
canonical publication and explicit column policy to expose only `orders.id`,
not `private_notes`. All account/source data and credentials are synthetic;
there is no native connection or model/query grant. Its ephemeral fixture
wrapping key is neither returned nor needed by the API.

The existing Compose workflow retains its default-off Chromium checks, then
explicitly grants stored metadata/policy privileges (never source ciphertext)
and enables metadata-only delivery for a second browser acceptance step.
The fixture script is mounted read-only into a one-shot test container; it is
not added to the production image or a runtime API. It returns only generated
fixture email/organization/source identifiers, not tokens or source credentials.
`catalog-enabled.spec.ts` logs in and checks actual HTTP 200/policy projection,
hidden-column suppression, no-store headers, stale-result clearing and 403 for
an unauthorized source. Without the explicitly seeded fixture it skips rather
than substituting mocked data.

Three local guard cases pass; one new real PostgreSQL fixture case is skipped
locally. Ruff and strict mypy **126 application files** pass; frontend
typecheck/lint and test inventory pass (three browser cases in two files).
Workflow YAML parses with standard runners and cleanup retained.
Actual enabled-browser acceptance is pending.
The fixture composes already-tested services without changing their behavior.

Initial [run 47475685867](https://github.com/om306316/QueryPilot/actions/runs/47475685867)
passed frontend and both Compose browser stages, including enabled metadata
delivery. Backend recorded **1045 passes / one failure**: the new seed regression
created a third synthetic organization outside the two-owner fixture and left
two sessions visible to an existing global session-token assertion. Its finally
cleanup now removes only that newly generated organization's fixture sessions;
retained source/catalog/audit history and application behavior are unchanged.

The coordinator verified [run 47478094831](https://github.com/om306316/QueryPilot/actions/runs/47478094831)
completed successfully at `13ed2b4942b34d86f8f5d1413695904bee8cb3f6`,
with backend, frontend and containers all successful. This accepts the fixture
cleanup and enabled browser-to-API filtered metadata path. Exact final case
counts were not independently retrieved in this session; no count is invented.
Repeated GitHub TLS timeouts prevented the local run read, so acceptance is
explicitly attributed to the coordinator's verified result.

## Protected question submission: verified

`api/v1/questions.py` wraps the existing owner-scoped encrypted `QuestionWriter`
with live cookie/CSRF authorization and typed `stored_only` receipts.
Configuration/startup, Compose and platform contracts add a separate default-off
development gate and external key; the shared runtime ciphertext privilege guard
now covers both source and question roles. No request/job/provider/source
execution is registered. The `/questions` React page clears submitted text,
bypasses all query/mutation/browser caches and renders only receipts, with
explicit uncertain-response warnings and no automatic retry.

Six offline configuration/default-off cases and two real PostgreSQL HTTP/role
cases cover safe activation, disabled delivery, strict input, true encrypted
storage/readback through the separate test reader, CSRF, key denial, safe
capacity/encryption errors and privileged/ciphertext startup denial. Five UI
cases cover gating, cleared text/caches, failures and invalid success state.
The full local backend gate passes **715 cases / 339 PostgreSQL skips**, Ruff,
strict mypy **127 files** and OpenAPI generation. Frontend generated contracts,
typecheck/lint, **42 tests** and production build pass. The first parallel UI
run timed out across unrelated existing screens on the shared host; one-worker
execution passed without changing assertions or timeouts. Browser test inventory
and standard-runner workflow YAML parse pass. Actual cloud acceptance remains
pending. See [scope and provisioning](architecture/analysis-questions.md#default-disabled-development-submission).
The existing synthetic Compose browser stages now check disabled question
delivery first, then explicit question-writer grants and an ephemeral masked
test key for real stored-only submission. This grants no question ciphertext
read, model/source permission or production activation.

Initial [run 47481387389](https://github.com/om306316/QueryPilot/actions/runs/47481387389)
passed frontend, but backend and gated Compose startup exposed a new shared-role
guard bug: the table bind mapping had been inserted into SQL text rather than
passed to `connection.scalar`. The guard failed closed instead of allowing a
reader role; parameter placement is corrected without weakening the privilege
check. Actual corrected integration acceptance remains pending.

Corrected [run 47482030142](https://github.com/om306316/QueryPilot/actions/runs/47482030142)
passed every job at `bda010343e62cb533b89215b13eca99c5b7f8786`: **1054
backend/AI cases**, **42 frontend cases**, two default/gated authentication
Chromium cases and one enabled catalog/protected-input Chromium case.
Actual PostgreSQL validated the shared runtime-role binding, encrypted
question submission and separate reader, and Compose exercised enabled
storage-only input without a model or query. Migrations/drift, TLS, Redis worker,
dependency audits, generated contracts and Docker acceptance passed.
Main remains `0101047b3f516c4a525c9c9efb64d3b1c8ad317d`.
No source/model dispatch, paid provisioning or PR is introduced.

## Owner intake registration and job observation: accepted

`services/intake_inventory.py` selects only owner-scoped request/job metadata,
never ciphertext or lease tokens. `api/v1/intake_requests.py` adds separate
default-off authenticated request registration and metadata observation.
It reuses immutable idempotent registration and displays actual optional
job metadata; it does not enqueue, claim, cancel, reconcile or dispatch a job.
`job: null` means no job exists and is not analytical success.
Settings/startup, Compose and platform/generated contracts are updated.
Three offline gate/route cases and three real PostgreSQL cases cover current
owner/CSRF protection, idempotent receipt, absent job, unknown/foreign denial,
no exposed runner endpoint, actual job read without lease-token SELECT, and
startup rejection of owner/question-reader/worker roles. The connected disposable
browser stage now registers/replays/observes protected input with no job dispatch.
Final local backend: 718 passed, 342 PostgreSQL cases skipped; mypy 129 files.
Frontend lint, generated types, typecheck and build passed. The full single-worker
suite had 37 passes and five existing Account timeouts on the shared host;
all seven Account cases then passed in isolation with unchanged timeouts and
assertions. All 42 cases therefore passed across those runs, not one full run.
Initial cloud run [47485970563](https://github.com/om306316/QueryPilot/actions/runs/47485970563)
passed backend and frontend; connected browser registration received the correct
429 because the earlier browser stage had consumed the shared ten-per-minute
peer budget. CI now waits 61 seconds between these disposable independent stages,
preserving the production limiter, test assertions and no-retry behavior.
Corrected [Actions 47486446025](https://github.com/om306316/QueryPilot/actions/runs/47486446025)
passed all jobs at `fe9b1f1aa00800e27d9da4850acc9a41b1411cda`: **1060 backend/AI
cases, 42 frontend cases and three connected Chromium cases across two stages**,
plus migrations/drift, TLS, Redis worker, Compose, audits and generated contracts.
The observer works with explicit metadata column SELECT and no job-token or
mutation grant. The runtime role guard also passed against actual PostgreSQL.
`main` remains `0101047b3f516c4a525c9c9efb64d3b1c8ad317d`.
No source/model dispatch, paid provisioning or PR is introduced. See
[precise grants and limitations](architecture/analysis-questions.md#owner-scoped-intake-registration-and-observation).
