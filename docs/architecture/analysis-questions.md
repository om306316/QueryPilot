# Protected internal analysis questions

This is a storage prerequisite for durable analysis jobs, not an analytical
endpoint or execution capability. It stores only a user's own question, never
source metadata, model responses or query results. A separately default-disabled
development submission route and UI now wrap this store; no worker, model
dispatch or source connection is enabled.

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

## Default-disabled development submission

`POST /api/v1/questions` requires a live cookie identity and Origin/CSRF/rate-limit
checks. It accepts only `QuestionPayload`; source IDs, model configuration and
execution requests are not accepted. It returns HTTP 201 with question UUID,
creation time and exact `stored_only` state after envelope/audit commit. It does
not register an analysis request, enqueue a job or dispatch a provider. API-key
identities are denied. Invalid input returns 422, capacity 409, and encryption
failure 503; no question or envelope appears in responses.

`QUERYPILOT_QUESTION_SUBMISSION_ENABLED=true` requires development/test local
authentication and separately injected `QUERYPILOT_QUESTION_WRAPPING_KEY`
(base64-encoded 32-byte material). Production activation rejects. Keep the key
outside the repository/database and stable for the lifetime of stored records;
the fixed development key ID is `development-question-v1`. No default key or
decryptor is constructed. The API process holds wrapping material, so this is
not a production KMS/process-isolation boundary. Startup rejects privileged
owner roles and runtime roles with SELECT on question-envelope fields.

After restricted local authentication provisioning, explicitly grant:

```sql
GRANT INSERT ON analysis_questions TO querypilot_api;
GRANT SELECT (id, organization_id, creator_membership_id, slot, created_at)
  ON analysis_questions TO querypilot_api;
```

Existing identity/organization-lock/audit grants still apply. Never grant
ciphertext SELECT to the submission role. Compose leaves the feature off and
passes the key without a fallback; migrations/smoke workers do not receive it.

The `/questions` page requires actual runtime availability and a signed-in
identity. Text clears at submission, bypasses query/mutation/browser storage,
and never appears in receipt UI. Unmount/identity changes abort outstanding
requests. Failures and malformed success receipts remain failures; there is no
automatic retry. A lost response may have committed storage, and duplicate
manual submission consumes another immutable slot. Idempotent HTTP submission,
history/readback, clarification continuation and analytical delivery are not
implemented by this route.

The default-disabled HTTP/UI and enabled synthetic storage-only Chromium path
passed in [run 47482030142](https://github.com/om306316/QueryPilot/actions/runs/47482030142)
at `bda010343e62cb533b89215b13eca99c5b7f8786`, including actual PostgreSQL
writer-role denial and separate authorized reader. This is input-storage
acceptance, not analytical execution.

## Owner-scoped intake registration and observation

An independent default-off `QUERYPILOT_INTAKE_REGISTRATION_ENABLED` development
gate exposes `POST /api/v1/questions/{question_id}/requests` and
`GET /api/v1/intake-requests/{request_id}`. Local authentication is required and
production activation rejects. Registration uses the existing immutable registry:
Origin/CSRF/rate-limit controls, fresh owner authorization, one record per question
and idempotent repeated receipt. It does not create or enqueue a job.

Observation requires the current creating identity and returns only request
metadata and the actual optional stored job snapshot. `job: null` explicitly means
no job exists, not completed work. Stored status/deadline are observations, not
a promise of live progress or remote completion; GET does not claim, renew,
reconcile or dispatch. There is no enqueue/cancel/claim HTTP endpoint.
The observer selects metadata columns explicitly and does not need question
ciphertext or job lease-token SELECT. HTTP includes no plaintext, token, SQL,
result or model output. API-key identities and other owners remain denied.

Additional restricted-role grants are explicit:

```sql
GRANT SELECT, INSERT ON analysis_requests TO querypilot_api;
GRANT SELECT (id, organization_id, creator_membership_id, status, revision,
  created_at, deadline_at, lease_expires_at, finished_at, reason,
  max_model_calls, max_reported_tokens) ON analysis_jobs TO querypilot_api;
```

Question metadata, identity, organization-lock and audit grants remain necessary.
No job INSERT/UPDATE, token SELECT, runner key or dispatch permission is granted
by this registration adapter. Startup uses the same non-owner/non-ciphertext
guard plus rejection of lease-token SELECT and any job mutation privileges.
UI lifecycle and cancellation will require a distinct runner-safe control
boundary rather than handing the browser or API a worker lease.

Actual [Actions 47486446025](https://github.com/om306316/QueryPilot/actions/runs/47486446025)
accepted this adapter at `fe9b1f1aa00800e27d9da4850acc9a41b1411cda`:
1060 backend/AI cases, 42 frontend cases and three connected Chromium cases
across the default-off and enabled disposable stages. The enabled flow registers
and replays the encrypted input's request, then observes `job: null`; no worker
was started for that analytical request.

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
