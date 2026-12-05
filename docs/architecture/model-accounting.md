# Internal durable model accounting

`ModelAttemptLedger` records bounded reservations and immutable usage history.
It does not dispatch a provider request, grant model/source egress, unwrap a
question, deliver a job, or prove that a remote effect occurred. Reservation
replay returns accounting metadata, never permission to repeat a request.

## Boundaries and budgets

Enqueue captures immutable budgets: defaults are two reservations and 8192
reported tokens, with policy caps of two and 32768. Changing controller policy
cannot change an existing job. Reservations bind the exact organization,
creator, job and opaque lease. Live identity and captured request revisions are
rechecked; running state and database-clock lease/deadline validity are required.
The database independently rejects a reservation whose lease expired after the
application clock read. Forced owner+tenant RLS protects both accounting tables.
Migration `0014_model_attempts` grants no runtime privileges.

A caller-supplied UUID identifies one immutable reservation. Changed job,
lease, provider, configured model/deployment reference or output allowance
conflicts. The reference is configuration metadata, not a returned provider
model name or a pinned/approved provider profile. Output allowance is bounded
at 4096 tokens. Metadata-only audit and insertion commit atomically.

Missing or explicitly unknown usage blocks another reservation. Known input
and output usage, including failed/cancelled calls, contributes to the reported
token budget. Actual input-token overshoot is retained and blocks subsequent
reservations; it is not discarded to make totals fit policy. This is neither a
pre-tokenized hard input limit nor a monetary/billing cap or invoice attestation.
Output reporting that contradicts the reservation is rejected.

## Observations and uncertainty

An observation records succeeded, failed or cancelled. Success requires known
usage; failure carries only a bounded static provider failure category.
Input/output counts are both known or both unknown. Explicit known zero is
different from missing/unknown usage; the usage snapshot reports whether every
reservation has known accounting.

One unknown failure/cancellation observation may receive one append-only known
settlement, preserving its original outcome and category. Known history cannot
be rewritten. Identical replay returns the original observation ID without
another audit event. Late accounting is allowed after expiry or terminal job
state for a live owner with the exact stored lease, but never renews processing
authority or enables another reservation.

Application serialization and database constraints/triggers protect sequence,
call/usage budgets, ownership, immutable records and observation history.
Deferred audit commit failures prevent receipts from escaping. Application
database roles and tenant/owner context setters remain trusted; GUCs are not
authentication for arbitrary SQL clients.

## Not yet implemented

An approved immutable provider/source-egress context, irreversible issued-effect
tracking and reconciliation, isolated dispatcher, encrypted outcomes, atomic
successful finalization and persisted graph/worker delivery remain required.
The intake graph is not connected to this ledger. No live model call is enabled.
