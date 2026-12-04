# Bounded structured model providers

The internal `ai_engine/providers` library defines a provider-neutral
`StructuredProvider` protocol with typed requests, replies, usage and failures.
Its chat-completions adapter implements fixed OpenAI and Azure OpenAI routing.
It is **not wired to the API, worker or a database connector**.
The internal [intake graph](intent-intake.md) can receive this adapter explicitly;
its composition tests use mocked HTTP, not live model calls.
No live model compatibility, model quality or analytical accuracy is claimed.

## Configuration and request boundary

`ModelProviderSettings` reads the operator-only `QUERYPILOT_LLM_` environment
namespace. `ENABLED` defaults to false. Enabling requires `PROVIDER` (`openai` or
`azure_openai`) and `API_KEY`; OpenAI also requires `MODEL`, while Azure requires
`AZURE_RESOURCE` and `AZURE_DEPLOYMENT`. Azure API version is pinned to
`2024-10-21`. `DEADLINE_SECONDS` defaults to 30 and must be between 0.05 and 120.
Secrets have no defaults and are excluded from settings representations.
These settings are not automatically forwarded by Compose or consumed by the
current smoke worker. Merely configuring the library does not enable analytics.

Endpoints are fixed HTTPS provider URLs, not caller-supplied base URLs.
Resource/deployment/model selectors are bounded and path-safe. The client
verifies TLS, ignores ambient proxy/certificate environment settings and refuses
redirects. Transport injection exists for deterministic tests; production
callers must not substitute a transport that weakens these properties.

Requests separate system instructions from untrusted user content and send one
non-streaming completion with strict JSON-schema output. The schema must be a
strict object, including nested object definitions; every property is required.
Optional information must use required nullable fields, not missing/defaulted
fields. Property names are not interpreted as schema keywords.

Instructions and input have separate character bounds; the serialized UTF-8
request, including schema, has a **65,536-byte** ceiling. Output is requested with
an explicit **1..4,096-token** maximum. No tools, automatic retries, provider
fallback, source access or SQL authority are available.

## Response, failure and cancellation boundary

The client requests identity encoding and rejects compressed/non-JSON replies.
It incrementally enforces a **1,048,576-byte** raw response ceiling, then requires
valid JSON without duplicate keys or nonfinite constants. Exactly one completion,
consistent nonnegative integer usage and a normal stop are required. Refusals,
truncation, tool/function payloads and strict output-validation errors fail
explicitly. Structured output is still untrusted model content, not evidence.

`ProviderFailure` exposes a static failure code, optional HTTP status and
available validated usage, never the vendor body, prompts or credential.
Consistent usage is retained when otherwise-valid envelopes contain a refusal,
incomplete answer or invalid structured output. Missing, contradictory or
over-limit accounting remains unknown, **not zero**. A timeout, transport failure
or cancellation does not prove that the provider performed no billable work.

An outer deadline bounds network streaming and pool waits; HTTPX also applies
connection/read/write/pool timeouts. Caller cancellation propagates and response
contexts close. Synchronous JSON/schema parsing has byte bounds, not preemptive
CPU isolation. The owning worker must close the adapter on shutdown.

## Verification and prerequisites

`ai_engine/tests/test_providers.py` uses only HTTPX mocked transports and synthetic
content. It covers both wire formats, routing/auth headers, disabled/invalid
configuration, strict schema/output/usage checks, byte boundaries, refusal,
HTTP/transport errors, no retries/redirects, deadline and cancellation cleanup.
Mock wire checks do not establish live provider/model/API-version support.

Before any real application integration, implement explicit authorized metadata
egress, tenant-owned jobs and budget accounting, model-specific context/pricing
policy, provider privacy/retention approval, durable cancellation/provenance and
the independent SQL/execution boundary. Request-byte and requested output-token
limits are not a complete input tokenizer, hard spending cap or remote
cancellation guarantee. Do not send customer metadata/data or enable paid model
calls under the approval to build these foundations.
