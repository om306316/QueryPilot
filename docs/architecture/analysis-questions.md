# Protected internal analysis questions

This is a storage prerequisite for durable analysis jobs, not an analytical
endpoint or execution capability. It stores only a user's own question, never
source metadata, model responses or query results. No HTTP route, runtime key
configuration, API-role grant, worker, model dispatch or source connection is
enabled.

## Input and encryption

`QuestionPayload` accepts version `question-v1`, 1..8192 characters and at most
16,384 UTF-8 bytes for the complete canonical JSON document. Blank text,
surrogates, unsupported control characters and additional fields reject.
Tabs and line endings are permitted. Exception rendering and model repr exclude
question text; explicit serialization intentionally produces plaintext for
encryption. Callers must never log that serialization or validation error inputs.

`QuestionEncryptor` and `QuestionDecryptor` reuse the existing AES-GCM envelope
implementation rather than adding a second cryptographic implementation.
Domain-separated associated data binds organization, creator membership,
question UUID and the UTC microsecond creation instant. Equivalent timezone
representations produce the same binding; naive timestamps reject.
Source-credential envelopes are not interchangeable with question envelopes,
even when keys and UUIDs match. Decryption also rejects authenticated but
noncanonical or unknown payloads.

The writer receives wrapping capability only. The reader receives unwrapping
capability separately. These interfaces are not process isolation or a production
KMS deployment. `DevelopmentKeyManager` remains restricted to development/test.
Each cryptographic service operation has a five-second asynchronous deadline;
this is not CPU preemption or a guarantee against a non-cooperative dependency.
Plaintext necessarily exists in the authorized reader's memory.

## Persistence and authorization

Migration `0011_analysis_questions` adds encrypted envelopes with bounded byte
columns, composite same-organization creator ownership, and unique per-owner
slots. Forced PostgreSQL RLS requires both transaction-local organization and
question-owner context. Statement triggers reject UPDATE, DELETE and TRUNCATE,
including statements matching no rows. Database owners/superusers and migration
operators are outside this non-owner application-role boundary.

Services use a live verified user/membership check and an organization lock,
which also serializes slot assignment and cooperating membership administration.
Only the creating membership can read; another administrator in the same
organization receives no plaintext. API-key identities are rejected because
analysis API-key scopes are not implemented. Connection context is
transaction-local, not session-global. The database role and context-setting
application code are trusted; these GUCs are not authentication for arbitrary
direct SQL clients.

Creation commits its metadata-only audit atomically with the envelope. Reading
does not return plaintext until its metadata-only read audit commits. Audit
failure propagates and rolls back; neither path manufactures success. Historical
questions do not authorize any future source access or model egress.

Tests use different restricted PostgreSQL roles for write-only envelope storage
and reading. The writer has INSERT and SELECT of metadata/slots, not SELECT of
ciphertext, wrapping keys or nonces. These are test grants only; runtime
application roles receive no question-table privileges from this migration.

## Explicit limitations

The initial immutable store permits **100 lifetime questions per membership**,
with no reset, deletion, retention, crypto-erasure or key-rotation workflow.
This is not a renewable quota or a complete organization-wide storage budget.
Do not expose it as production retention management or unrestricted onboarding.

Separate [internal job control](analysis-jobs.md) now adds durable leases and
cancellation/uncertainty records over these registrations. There are still no
execution approvals, source-bound EXPLAIN requests, result storage or analyst UI.
An encrypted question reference is not SQL execution authority.

## Immutable request registration

`AnalysisRequestRegistry` registers one immutable request per owned question.
Migration `0012_analysis_requests` enforces exact organization/creator/question
ownership through a composite foreign key, positive user/membership revisions,
forced owner+tenant RLS and immutable statement guards. No runtime grants are
added. The question's existing 100-per-membership lifetime bound also bounds
registrations because a question can have only one request.

Every call, including an idempotent replay, checks the current user/membership
and rejects API-key identities. An organization lock serializes registration
with cooperating writers. The first call atomically stores a metadata-only
audit and the current user-authentication/membership revisions. Concurrent or
later duplicate calls return the original receipt without another registration
or audit event. Audit failure rolls back the insert and permits a clean retry.
Only metadata/IDs are read; this service has no cryptographic capability and
does not decrypt the question.

Replaying after identity revisions change does **not** rewrite historical
snapshots or authorize execution under new permissions. Future workers must
revalidate the snapshots and independently resolve current source, model-egress
and context permissions. These records are registrations, not queued work:
there is no broker message, outbox delivery, graph checkpoint, model
attempt accounting or completion status in a registration. Lease/control
records are separate. No caller-supplied source, metric,
timezone or model policy has been pinned by registering a question.

Commit-boundary regression cases install a synthetic, scoped PostgreSQL
`DEFERRABLE INITIALLY DEFERRED` audit constraint trigger. They distinguish a
successful flush from a failed commit for create, read and registration.
Cancellation cases stop after the audit flush, while deadline cases exercise
the real five-second cryptographic deadline and verify dependency cancellation.
All require the disposable integration database; they do not alter runtime
audit policy or replace commit checks with mocked success.
