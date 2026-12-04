# Deterministic demo ledger calculations

The approved [demo business definitions](system-design.md#demonstration-business-schema-and-semantics) are
implemented in `ai_engine/analytics/allocation.py` and `ledger.py`. These are
offline calculation primitives, not an analytical API, a customer metric
registry or evidence that an agent can answer questions.
They do not infer definitions for another organization's data.

## Money and allocation

The supported subset is USD with nonnegative, finite, exact-cent input money up
to `9999999999999999.99`. Discounts are fractions in `[0,1]`, with at most six
fractional places. Positive integer item IDs fit signed 64 bits; line quantity
is at most one million. A call has 1-1,000 unique line IDs. Unsupported values
raise a safe domain error, never round an input payment, silently discard a line,
or fall back to floating point.
Decimal representations are bounded to exponents `[-6,18]` before exact
conversion, including redundant trailing-zero representations.

Historical line value is quantity times the recorded unit price times one minus
discount, rounded half-up to cents. Catalog price is not substituted.
Payment/refund magnitudes allocate proportionally to those **rounded line
values** using integer largest-remainder cent allocation. Item ID breaks ties;
output is sorted by item ID. The sum always equals the input magnitude.
Zero-value orders accept only zero allocations.

Call allocation separately for each capture/refund event, then apply its ledger
sign. Aggregating events before allocation can change cent tie-break outcomes.
The helper does not establish that the supplied lines belong to a payment's
order: a future source/result validator must prove that relationship and prevent
unaggregated payment/item join fan-out.

## Recognition totals

`summarize_payments` requires explicit aware start/end instants and normalizes
comparisons to UTC, using a half-open interval. It accepts at most 10,000 complete
ledger records and rejects duplicate payment IDs, including out-of-period
duplicates. Unsupported amounts/IDs, naive timestamps, overflowing instants,
zero refund magnitudes and empty/reversed periods fail explicitly.

Captured revenue includes successful captures in the recognition period;
positive refunds in that period subtract from net revenue. Failed/pending
payments contribute zero. A refund may refer to an older order and legitimately
make a period's net revenue negative. Average order value uses captured revenue
divided by distinct orders with a successful capture in that same period.
Multiple captures do not multiply its denominator; refunds do not add orders.
The average remains an exact rational USD value; display rounding is deliberately
not silently introduced. A zero denominator returns undefined (`None`), not zero.

Money uses integer cents and exact rational arithmetic internally. Decimal
outputs are constructed exactly, independent of the ambient Decimal context;
there is no binary-float conversion or model-generated arithmetic.

## Evidence boundary

Focused cases cover half-up ties, rounded attribution weights, stable ID ties,
cent conservation across many combinations, zero orders, exact money/record
bounds, unsupported input, payment multiplicity, refund-only periods, recognition
boundaries/time offsets, duplicate fan-out and low-precision Decimal contexts.

Inputs must be complete, authorized and bound to actual source/result evidence
before these functions can support a user-visible claim. The functions alone
cannot detect truncated pages, missing events, wrong currencies, unapproved
source semantics or forged records. Cohort refund rates, customer metrics, benchmark references,
claim verification and causal methods remain separate unimplemented work.
The [versioned synthetic fixture](../deployment/synthetic-demo.md) is a separate
operator-only development/test source and does not change this evidence boundary.

## Explicit calendar planning

`analytics/calendar.py` adds an offline `complete_calendar_months` planner.
The caller must supply an aware reference instant and an explicit named IANA
organization timezone (or `UTC`); no live clock, machine-local timezone,
abbreviation inference or missing-timezone-data fallback exists. The default is
the approved **six complete calendar months**, excluding the current local month;
an explicit count must be an integer from 1 through 24. Booleans/coercion deny.

The immutable result records the normalized reference instant, exact timezone
key, ordered month labels and exact UTC half-open start/end instants. Calendar
arithmetic handles varying month lengths, leap years, year rollover, fractional
offsets and DST, not fixed 30-day/24-hour approximations. The same instant
expressed with a different offset produces the same window for the same
organization timezone. At the demo's April 1 UTC clock, Los Angeles is still
March 31: its six complete months correctly differ from UTC's window.

Naive/imaginary/overflowing references and out-of-range calendar arithmetic
reject explicitly. Where a timezone has a missing or repeated **month-boundary
midnight**, both folds are round-tripped through UTC; zero or multiple valid
instants require an explicit policy/clarification rather than silently selecting
an offset or shifting the boundary. Auxiliary `posix/`/`right/` trees and
machine-local zone keys are not supported.

Timezone rules are deployment inputs. This helper does not record an IANA-data
release or promise stability across changed rule databases: a future persisted
analysis must pin the resulting UTC bounds as well as timezone/reference metadata.
The returned object is not a trusted persisted plan or executable authorization.
No SQL/query route, user timezone setting, comparison/cohort/inactivity planner,
LLM date reasoning or organization metric interpretation is enabled.

Focused cases include the fixed synthetic ledger's independent six-month capture
goldens, exact DST durations and rejected historical Cairo/Havana midnight
ambiguities. All 32 focused cases pass locally; full backend/AI regression passed
335 cases with 43 integration skips. Ruff and mypy (78 files) pass.
Commit `2108322b50ad4871d76ec16d3ab832ad33cc11a5` passed
[actual integration acceptance](https://github.com/om306316/QueryPilot/actions/runs/47419953630):
378 backend/AI cases, plus frontend, migrations, Redis/worker, TLS,
Compose and Chromium. This remains an offline primitive, not a live analyst.
