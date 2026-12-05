# Provider policy, owner consent and issued markers

These are internal libraries, not live model dispatch or source-egress approval.
The original policy/issued-marker scope is **question text only**. Neither an intake metric inventory,
source schema, descriptions, sample rows, SQL results nor arbitrary tool input is
covered. The existing intake graph sends metric definitions, so this scope is
insufficient to connect that graph. Separate single-definition consent is
described below; it does not broaden the existing issued marker.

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

## Separate single-metric definition consent

`MetricModelConsentService` adds an internal, narrower bridge rather than
implicitly upgrading question-text consent. The current actor must be both
the exact request owner and an active administrator; this deliberately restricted
admin-owned workflow supplies explicit source-operator and question-owner consent
in one action. Another administrator cannot consent on that owner's behalf.
Delegated analyst consent and a disclosure/approval UI are not implemented.

The request must already have live question-text consent to an exact live provider
profile. The administrator independently needs current `catalog.read` eligibility
and selected-column policy covering the exact latest approved metric definition.
Explicit consent binds one request, question-consent UUID, profile UUID,
source/catalog/metric UUIDs, canonical definition SHA-256 and both source-grant
and column-policy IDs/revisions. There is one immutable consent per request.
Replay neither switches definitions/profiles nor extends its deadline.
Expiration is clipped to the existing question/profile consent, at most
300 seconds from the new record's creation.

Migration22 enforces owner+tenant RLS, composite request/question/profile/source/
catalog FKs, bounded revisions/hash/key/lifetime and immutable
UPDATE/DELETE/TRUNCATE guards. Its INSERT guard independently requires the
current admin-owner request, unrevoked current profile, exact question consent,
current source/catalog/grant/policy and exact latest approved definition digest.
Grant/policy IDs are historical observations, not live FK capabilities; replacing
their IDs or revisions invalidates resolution even if columns are unchanged.

Resolution rechecks current authority and exact pins, commits a metadata-only
audit before releasing the definition, and returns `requires_dispatch_gates`.
A missing, hidden, revised or revoked binding rejects rather than rebinding.
Consent and resolution fail closed on deferred audit-commit failure. Neither
operation reads question ciphertext, decrypts keys, creates a provider client,
marks an external effect, enqueues work or sends data.

The scope is **single_metric_definition_only**: one approved typed definition,
including its explicit relation/column identifiers, description and approved
filter constants. It does not cover a whole schema inventory, arbitrary tool
inputs, sample rows, SQL results or other metric definitions. Query execution
still needs its independent scope/policy; metadata consent cannot grant it.
Existing question-text issued markers remain insufficient for this payload.
A separate combined-scope issued marker is described below. A future dispatcher
still needs current consent/source policy checks at send time, exact provider/
credential resolution and existing cost/lease/cancellation gates. No HTTP
consent or execution route, live graph dispatch or schema-egress permission is
enabled by this library.

## Explicit combined-scope issuance

`ModelEffectLedger.mark_issued` remains question-text-only. The separate
`mark_metric_issued` operation requires the exact single-metric consent UUID
in addition to the existing question consent, live owned job lease, unobserved
reservation and exact enabled provider/credential configuration. It reuses the
transaction-local metric-consent loader to reauthorize current source/catalog/
columns/definition and clips the issued deadline to both consent scopes.

Migration23 adds a nullable, owner-bound metric-consent FK to the immutable
issued row. NULL preserves existing question-only behavior. A separate INSERT
guard independently verifies the exact current metadata consent, request,
source/catalog, approved definition digest, grant/policy IDs/revisions and
deadline. Existing job/profile/observation/lease guards still run.
No existing row can be upgraded: UPDATE remains forbidden and either issue
operation rejects an already-issued or observed reservation.
The explicit receipt scope is `question_and_single_metric_definition`.
Issue and its audit commit atomically; a receipt cannot escape a deferred
audit failure.

Issuance remains potential external work, not proof of an HTTP request or actual
usage. This increment does not construct a provider or decrypt question/key
material. The existing question-only key resolver explicitly rejects a
metric-scoped effect before unwrap, and an independent database INSERT guard
blocks using the old question-only resolution shape for that scope. The
[explicit metric key path](model-credentials.md#explicit-metric-scoped-resolution)
now adds exact scope/current-authority resolution without changing the original
default. The [scoped input builder](model-credentials.md#exact-scoped-intake-context)
now supplies only the protected question and one approved monetary vocabulary
projection; reference clock/timezone remain local. Exact payload/key/effect
agreement and current-authority bounded dispatch are composed by the internal
[metric graph runner](model-credentials.md#bounded-durable-metric-graph).
Its provider is explicitly injected; no default live worker/API activation or
source execution is enabled.
There is no runtime graph dispatch, schema inventory consent, source query or
automatic retry introduced by this marker.
