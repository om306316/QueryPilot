# Internal durable analysis-job control

This is a control-plane prerequisite, **not an analytical worker or execution
approval**. No Celery delivery, outbox event, model/SQL effect, source credential,
question unwrap, result artifact or HTTP route is wired into it. Existing smoke
jobs remain separate. A control lease cannot authorize an external request.

## Ownership and idempotency

One job may exist per immutable analysis request; its ID is the request ID.
Composite ownership and forced owner+tenant RLS bind the job to the exact
request, creator membership and organization. Enqueue and claim reauthenticate
and check the request's captured user/membership revisions. Re-enqueue returns
the existing record; it never resets state, deadlines or authorization.

Owner reads/cancellation reauthenticate but do not require stale snapshots to
be current: an active owner may still inspect or stop historical work after an
identity revision changes. Another administrator cannot control it, even with
its lease token. API-key identities remain unsupported. Shared application DB
roles/context setters are trusted, as for protected questions; GUCs are not
authentication for arbitrary direct SQL clients. Runtime roles receive no new
grants from migration `0013_analysis_jobs`.

## Clock, leases and fencing

PostgreSQL `clock_timestamp()` supplies creation, claim, reconciliation and
transition times. Server policy caps job lifetime at 300 seconds and lease
duration at 60 seconds; defaults are 300/60. A lease is clipped to the persisted
job deadline. The database separately constrains the 300-second job window and
lease/deadline consistency. These are database wall-clock deadlines, not a
monotonic cross-host timer or a replacement for remote execution timeouts.

Concurrent claims have one winner. A random opaque UUID fences the sole lease;
snapshots omit it and its repr masks it. Every state change uses a revision
compare-and-swap; finalization additionally predicates the actual UPDATE on the
stored token and unexpired database-clock lease/deadline. An organization lock
serializes cooperating access changes; CAS still rejects an out-of-band stale
state write. Triggers preserve identity/deadline and an assigned lease, require
one-step revisions, prohibit terminal rewrites and reject DELETE/TRUNCATE.

There is **one attempt only**: no lease replacement, heartbeat, automatic
retry or reclaim. A lost claim response can therefore leave work unclaimable.
This intentionally prefers reconciliation over duplicate effects.

## Lifecycle

`queued -> running` creates the lease. A queued cancel becomes `cancelled`.
A running cancel becomes `cancel_requested`, not a claim that work stopped.
The live lease holder must acknowledge it before control state becomes
`cancelled`. It can instead report `failed`; a late cancel cannot overwrite a
terminal state. These acknowledgements are trusted control-worker statements,
not proof that an external database acknowledged cancellation.

A never-claimed deadline becomes `expired`. An expired running or
cancel-requested lease becomes `uncertain`, never queued again or assumed to
have consumed zero resources. `reconcile` performs this transition explicitly;
claim/cancel/finalization also check expiry. Read-only `get` reports persisted
state and its expiry, not a background cleanup guarantee. Only active owners
can call this library; no unattended reconciliation scheduler is installed.

All changes commit metadata-only audit atomically. Repeated no-op owner
cancellation/reconciliation creates no second transition. An audit flush or
deferred commit failure rolls back state and prevents a lease/success receipt
from escaping. Safe static reasons are stored, not raw worker/provider errors.

Migration `0019_intake_stop` adds `running -> intake_stopped` only with a matching
non-candidate encrypted checkpoint and current ledger/request authority. This
closes further intake authority without declaring an analytical answer or remote
completion. The original lease/deadline remain immutable; subsequent claim,
reservation and finalization are denied. The checkpoint and stop audits commit
atomically. Database checks run after acquiring the UPDATE row lock, including
real expiry while waiting. Cancellation cannot be overwritten by intake stopping.

An intake stop may retain unknown model usage; it is not proof of billing or
remote cancellation. Later accounting settlement does not reopen the job or
rewrite the checkpoint. Reconciliation preserves the stopped record after its
historical lease expires. A clarified question requires a new protected request
and consent, not renewal of this lease. Follow-up linking and delivery are pending.

## Remaining boundaries

There is deliberately **no completed/successful state or success finalizer**
until encrypted outcomes and evidence can be committed with completion.
The standalone `security/analysis_outcomes.py` codec now protects bounded
canonical structured intake outcomes with separate wrap/unwrap interfaces.
Its authenticated domain binds organization, owner, job, lease, outcome ID and
UTC creation instant; it cannot substitute a question/source envelope.
It is not a persisted outcome store, usage/evidence verifier or success finalizer.
A separate [intake checkpoint store](intake-checkpoints.md) persists one encrypted
stage outcome with a frozen ledger snapshot; it never completes the analytical job.
The control record does not store a graph checkpoint. A separate
[model-accounting ledger](model-accounting.md) captures immutable per-job budgets,
reservations and known/unknown usage without dispatching requests.
Source/model-egress permission, effect reservation/reconciliation,
remote cancellation evidence, immutable executable approvals, persisted
outcomes, delivery and a real worker remain mandatory before connecting it
to external effects. Never treat a lease or a worker-reported failure as proof
that a remote query did not execute.

The existing immutable 100-question lifetime cap also bounds requests/jobs per
membership. Production retention, purge/crypto-erasure and renewable quotas
remain unimplemented.
