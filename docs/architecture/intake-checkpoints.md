# Encrypted intake checkpoints

This is a standalone persistence library, not an analytical result store,
LangGraph checkpointer, worker dispatcher or successful job finalizer.
`IntakeCheckpointWriter` records one immutable intake outcome per owned job;
duplicate writes fail rather than overwrite or silently accept changed content.
The default persistence-only operation leaves jobs running. An intake candidate
is not an approved query or answer.

The producer reauthenticates, checks captured request revisions and the exact
live running lease. Stored status and usage must exactly match the durable model
ledger at insertion. Unknown usage is recorded as unknown, never fabricated zero
usage. A database guard independently verifies counts and the actual lease after
acquiring the job row lock, including expiry during encryption or lock waiting.
The checkpoint is a frozen accounting snapshot: later usage settlement does not
rewrite it. Current accounting remains available from the separate ledger.

Outcome envelope authentication binds tenant, owner, job, lease, outcome UUID
and creation instant. The strict versioned payload is canonical and bounded.
The writer only needs wrapping plus metadata SELECT/INSERT; a separate live-owner
reader has unwrapping and ciphertext SELECT. The reader verifies stored metadata
against authenticated plaintext. Both paths commit metadata-only audit before
returning. Crypto operations have five-second asynchronous deadlines; this is not
CPU preemption or a production KMS/process-isolation boundary.

Migration `0015_intake_checkpoints` grants no runtime privileges. Composite exact
job/owner/lease foreign keys, forced owner+tenant RLS, bounded envelope/accounting
constraints and immutable UPDATE/DELETE/TRUNCATE triggers apply independently of
service checks. The existing immutable question/request lifetime bound limits
checkpoint count. Shared application role/context setters remain trusted; GUCs
are not arbitrary SQL-client authentication.

The opt-in `stop_intake=True` path atomically persists a non-candidate checkpoint
and transitions the control record to `intake_stopped`. A candidate cannot take
this path. Migration `0019_intake_stop` independently checks current request
authority, real post-lock expiry and checkpoint/current-ledger agreement.
The question-only classifier uses this path so clarification/rejection/failure
cannot leave authority for another call. Default checkpoint behavior is unchanged.
Stopping does not renew the lease, declare analytical success or assert remote
completion. Unknown usage stays unknown; late settlement changes only the ledger.
Stop audit/commit failure or cancellation rolls back both checkpoint and state.

No runtime graph, HTTP route or result-export path is connected. Source/metric
approval and revision checks, immutable model-egress consent, issued-effect
tracking, evidence verification, protected analytical results and atomic
successful completion remain required before real execution or user answers.
