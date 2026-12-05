# Provider policy, owner consent and issued markers

These are internal libraries, not live model dispatch or source-egress approval.
The approved scope is **question text only**. Neither an intake metric inventory,
source schema, descriptions, sample rows, SQL results nor arbitrary tool input is
covered. The existing intake graph sends metric definitions, so this scope is
insufficient to connect that graph.

## Immutable policy and consent

An active non-API-key administrator registers a secret-free, versioned provider
profile: provider, exact model/deployment, Azure resource/API version when needed,
and an opaque credential-version reference. Arbitrary endpoints and API keys are
not profile fields. The reference is not a resolved or verified vault credential.
Runtime matching requires an enabled, complete validated configuration and the
same credential-version reference. A trusted exact-version key resolver remains
required; matching metadata cannot prove secret material came from that resolver.

Profiles expire after seven days and have an immutable 100-slot organization
lifetime bound. Registrar user/membership revisions and administrator status must
remain current. Any active administrator may append one irreversible revocation.
Changing or disabling the registrar invalidates the profile rather than
implicitly renewing administrative authority.

Only the exact live request owner can consent to question-text egress. Consent
binds one request and profile, rechecks captured identity revisions and lasts at
most 300 seconds, clipped to profile expiry. Replay never extends it or switches
profiles. An expired consent cannot be renewed; create a fresh owned question/
request through the normal bounded lifecycle. These temporary lifetime bounds
are not production retention or renewable quota policy.

Migration `0016_model_policy` adds forced tenant RLS for policy metadata and forced
owner+tenant RLS for consent. Insert checks bind creators to application owner
context, with independent current-administrator/request/profile guards.
Configuration size and lifetimes are database-constrained. UPDATE/DELETE/TRUNCATE
are forbidden. All policy/consent changes commit metadata audit atomically.

## Irreversible issued boundary

`ModelEffectLedger.mark_issued` binds one exact unobserved model reservation,
request-owner consent, live job lease, current policy and matching configured
provider/credential reference. One immutable marker exists per reservation.
Replays fail rather than return another dispatch receipt. Prior observations
also block issue. The deadline is clipped to the persisted lease, job, consent
and profile, with an absolute 60-second maximum window.

Migration `0017_model_effects` independently enforces owner/tenant foreign keys,
RLS, current authority, reservation/profile agreement, unobserved status and
post-lock database-clock deadlines. Issue and audit commit together; no receipt
escapes cancellation or deferred audit failure.

An issued marker records potential external work, not proof of an HTTP request,
remote completion, model usage or zero billing. Missing observations remain
unknown. A future dispatcher must persist this boundary **before** sending,
never repeat it after lost acknowledgements, respect cancellation/deadlines,
constrain payload to the consent scope and reconcile uncertain outcomes.
Revocation cannot retroactively prove that an already-issued external request
did not occur.

No HTTP route, key resolver, dispatcher, plaintext reader or provider client is
connected to these services. Shared application DB roles/GUC setters remain
trusted, not authentication for arbitrary SQL clients. Source/metadata consent,
real worker identity, isolated key handling, complete graph delivery and
analytical outcome/evidence finalization remain separate requirements.
