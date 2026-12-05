# Protected model keys and explicitly scoped resolution

## Implemented internal boundary

Migration `0018_model_credentials` adds immutable, encrypted model-key versions
and one resolution journal entry per exact issued effect. A current non-API-key
administrator registers validated environment settings through a wrapping-only
service. The sealed payload contains the exact provider/model/Azure target,
opaque credential UUID, API key and request deadline. Normal serialization masks
the key; explicit plaintext serialization is used only inside encryption.
Canonical versioned UTF-8 JSON and domain-separated authenticated context bind
tenant, registrar, credential UUID and UTC microsecond creation instant.
Each organization has 100 lifetime registration slots, with seven-day expiry.
Changing an environment key requires a new registered version and consented
profile; it does not replace the material inside an existing version.

A separate unwrap service requires the exact current request owner, live job
lease, unobserved issued marker, active question-text consent/profile and current
key registrar authority. The decrypted descriptor must equal the consented
descriptor, not merely name the same provider. An immutable resolution entry and
audit commit precede secret return. Concurrent/replayed resolutions cannot
return another key. A lost committed receipt deliberately cannot be redelivered.
Database guards recheck real expiry after acquiring the job lock.

The metadata-only `QuestionClassifier` composes the protected question reader,
reservation, irreversible issue, one-time resolution, structured provider and
encrypted checkpoint store. Its provider factory is explicitly injected; there
is no default network factory or API/worker registration. Providers must dispatch
only in `generate`, not construction/context entry. The classifier:

- Sends only the exact owned question in an untrusted JSON field and a fixed
  classification instruction/schema. No metric, schema, source sample, result,
  arbitrary prompt or tool channel is accepted.
- Uses the sealed key, never a key substituted through configuration metadata.
  Current lease/request/consent/profile/key registrar authority is checked again
  before `generate`. Monotonic elapsed time subtracts transaction/commit delay
  from the database-derived window without assuming synchronized host clocks.
- Makes one call, with no retries after issue or lost acknowledgement. Structured
  failures and cancellation preserve unknown usage rather than inventing zero.
  Known accounting is committed before the checkpoint; reported input-token
  overshoot is retained and produces a token-budget failure.
- Rejects mutation intent, marks forecast/exploration unsupported and requires
  clarification for every other class. There is no analytical candidate,
  generated SQL, numerical answer, source execution or job-success transition.
  The classifier now closes intake authority atomically with its non-candidate
  checkpoint using `intake_stopped`; that state is not analytical success.

## Explicit metric-scoped resolution

The original `ModelKeyResolver.resolve` remains question-text-only.
`resolve_metric` separately requires the exact single-metric consent UUID on
the issued marker; neither operation upgrades or downgrades the other scope.
Missing or invalid explicit consent IDs reject before transaction/unwrap rather
than defaulting to question-only behavior. The explicit issuance operation
enforces the same invariant.

The scoped resolver reuses all original current owner, lease, unobserved,
once-only, profile, sealed descriptor and credential registrar checks. It loads
the exact current metadata consent/source/catalog/column/approved-definition
pins before decrypting and again after crypto, clips the deadline to that consent,
and commits an immutable scope-bound resolution plus distinct audit before
returning a masked `ResolvedMetricModelKey`. An audit-commit failure cannot
release the secret receipt. The reader needs selected metadata table permissions,
not source credential ciphertext.

Migration24 adds the owner-bound optional metric-consent foreign key on
resolution records. NULL preserves old rows and defaults. The scope guard
requires exact agreement with the immutable issued effect and independently
checks current metadata authority for non-NULL scope. All original key
resolution/job/profile/credential guards and immutability remain in force.

This is internal key authorization, not a payload builder or proof of a model
request. A combined dispatcher still needs protected question delivery, exact
single-definition payload construction, fresh authority checks immediately
before send, existing cost/lease/cancellation gates and conservative accounting.
No default model client, worker/API dispatch or live analytical graph is enabled.

## Exact scoped intake context

`MetricIntakeContextBuilder` separately composes current metadata authorization
and the protected question reader under an exact live owned job lease. It checks
and audits the exact consent/source/catalog/columns/definition/profile binding
before decrypting the question, then checks again after the question reader's
independent audited transaction. No nested organization-lock transactions are
held across the reader. Revocation, expiry, cancellation or an audit-commit
failure rejects rather than returning a stale context.

The context pins the source/catalog/metric UUIDs, canonical digest, actual metric
version revision and the minimum consent/job/captured-lease expiry. Its frozen
reference clock and IANA timezone are local planning inputs. Only the dedicated
`model_payload_json` projection is within the question-plus-single-definition
egress scope: the owned question and one approved metric's exact friendly ID,
revision, description, currency and dimension names. It contains no clock,
timezone, source identifiers, SQL, samples or other metrics.

This monetary intake slice supports explicitly currency-bound SUM metrics only.
COUNT remains available in the deterministic planner but cannot acquire an
invented currency to fit this intake contract. It rejects as unsupported.
Context objects are masked, not signed capabilities, and still require current
send-time authority, exact scope/key/payload agreement, bounded durable model
accounting and graph/checkpoint integration. Do not send the broader
`IntakeInput.context_json` under this consent scope. No provider, key resolution,
worker/API or default graph dispatch is activated by this builder.

## Bounded durable metric graph

`MetricIntakeRunner` builds the protected exact context internally and runs the
existing LangGraph through a durable structured-provider adapter. It accepts
only the two canonical classification/extraction request schemas, fixed
instructions, exact frozen input and output-token limits. The first call uses
question-only issuance/key resolution; the second explicitly uses the exact
metric consent and combined-scope key. Each reservation, issued marker and
one-time key resolution commits before the injected provider can send.

The extraction wire payload is the consent-only projection, not the broader
graph input JSON. Clock/timezone stay local; model instructions explicitly ask
for a relative period enum. Shared dispatch authorization checks current
owner/request/lease/profile/key registrar, exact effect/resolution scope,
unobserved status and, for extraction, exact current source/catalog/columns/
definition/digest/vocabulary. Monotonic elapsed time subtracts transaction
and audit-commit delay from the database window.

The adapter never retries. Provider failures, timeout and cancellation preserve
unknown accounting when usage is absent; reported usage commits before graph
checkpointing. The runner requires exact agreement between graph and durable
ledger totals. Input-token overshoot becomes a failed encrypted checkpoint
rather than an analytical candidate. Deferred audit failure cannot release
an issuance/key/checkpoint receipt. Authority or unexpected persistence errors
propagate; they can leave a conservative issued/unobserved record, not fabricated
zero billing or a success-shaped fallback.

Non-candidate checkpoints atomically stop intake. Candidates contain only
approved semantic references and frozen calendar windows, remain non-executable,
and leave the job running for independent query/execution gates. The immutable
request metric consent preserves their exact source/version/digest binding.
The factory must not send during construction/context entry. No default
network factory, live worker/API registration or source query runner is added.

## Explicit limitations

The accepted tests use synthetic keys and HTTP mock transport, not authorized
live vendors or customer data. The existing metric-bearing LangGraph is not
connected under question-text-only consent. Source/metadata egress consent,
worker/API delivery, clarification continuation and analytical completion still
require separate implementation.

An issue/resolution journal is a conservative potential-effect record, not proof
of HTTP delivery, remote cancellation, billing or completion. Revocation cannot
undo a request already sent. Late/failed persistence can leave an issued call
without a checkpoint; reissue is prohibited, and missing usage remains unknown.
Expired leases cannot persist a stage output even if late accounting is known.
Invalid/conflicting provider accounting surfaces an error rather than producing
a successful outcome.

The shared application role and transaction-local tenant/owner settings are
trusted application context, not authentication for arbitrary SQL clients.
Metadata-only writers and unwrap readers are separate capabilities, not deployed
process isolation. The development envelope manager is not a production KMS.
Python object masking does not guarantee in-memory secret erasure.
