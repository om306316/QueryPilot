import asyncio
import json
from collections.abc import AsyncIterator
from dataclasses import replace
from typing import ClassVar

import httpx
import pytest
from pydantic import BaseModel, Field, JsonValue, SecretStr, ValidationError

from ai_engine.providers.chat import ChatCompletionsProvider, _payload
from ai_engine.providers.contracts import (
    ProviderFailure,
    ProviderFailureCode,
    StructuredOutput,
    StructuredProvider,
    StructuredRequest,
    TokenUsage,
)
from ai_engine.providers.settings import ModelProviderSettings, ProviderKind


class Answer(StructuredOutput):
    count: int
    explanation: str


def settings(
    provider: ProviderKind = ProviderKind.OPENAI, *, deadline: float = 1.0
) -> ModelProviderSettings:
    return ModelProviderSettings(
        enabled=True,
        provider=provider,
        api_key=SecretStr("synthetic-provider-key"),
        model="synthetic-model",
        azure_resource="synthetic-resource",
        azure_deployment="synthetic-deployment",
        deadline_seconds=deadline,
    )


def model_request() -> StructuredRequest[Answer]:
    return StructuredRequest(
        "answer_v1", Answer, "Return structured data only.", "Untrusted input.", 64
    )


def wire(
    *,
    content: str = '{"count":3,"explanation":"synthetic"}',
    finish: str = "stop",
    root: dict[str, JsonValue] | None = None,
    message: dict[str, JsonValue] | None = None,
    usage: dict[str, JsonValue] | None = None,
) -> bytes:
    message_value: dict[str, JsonValue] = {"content": content}
    message_value.update(message or {})
    usage_value: dict[str, JsonValue] = {
        "prompt_tokens": 20,
        "completion_tokens": 10,
        "total_tokens": 30,
    }
    usage_value.update(usage or {})
    value: dict[str, JsonValue] = {
        "model": "synthetic-model-revision",
        "choices": [{"finish_reason": finish, "message": message_value}],
        "usage": usage_value,
    }
    value.update(root or {})
    return json.dumps(value, separators=(",", ":"), ensure_ascii=True).encode()


def response(data: bytes, status: int = 200, /, **headers: str) -> httpx.Response:
    return httpx.Response(
        status,
        headers={"Content-Type": "application/json"} | headers,
        stream=httpx.ByteStream(data),
    )


@pytest.mark.parametrize("kind", list(ProviderKind))
def test_provider_contract_uses_fixed_https_routing_strict_schema_and_environment_free_transport(
    kind: ProviderKind, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://must-not-be-used.invalid:1")
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        body = json.loads(request.content)
        assert body["n"] == 1 and body["stream"] is False
        assert body["max_completion_tokens"] == 64
        assert "tools" not in body
        assert body["messages"] == [
            {"role": "system", "content": "Return structured data only."},
            {"role": "user", "content": "Untrusted input."},
        ]
        schema = body["response_format"]["json_schema"]
        assert schema["strict"] is True and schema["schema"]["additionalProperties"] is False
        assert request.headers["accept-encoding"] == "identity"
        if kind == ProviderKind.OPENAI:
            assert str(request.url) == "https://api.openai.com/v1/chat/completions"
            assert request.headers["authorization"] == "Bearer synthetic-provider-key"
            assert "api-key" not in request.headers and body["model"] == "synthetic-model"
        else:
            assert str(request.url) == (
                "https://synthetic-resource.openai.azure.com/openai/deployments/"
                "synthetic-deployment/chat/completions?api-version=2024-10-21"
            )
            assert request.headers["api-key"] == "synthetic-provider-key"
            assert "authorization" not in request.headers and "model" not in body
        return response(wire())

    async def run() -> None:
        async with ChatCompletionsProvider(
            settings(kind), transport=httpx.MockTransport(handle)
        ) as adapter:
            provider: StructuredProvider = adapter
            result = await provider.generate(model_request())
            assert result.value == Answer(count=3, explanation="synthetic")
            assert result.usage == TokenUsage(20, 10)
            assert "synthetic-provider-key" not in repr(adapter)
            assert "Untrusted input" not in repr(model_request())
            assert "explanation" not in repr(result)
        assert len(seen) == 1
        with pytest.raises(ProviderFailure) as error:
            await adapter.generate(model_request())
        assert error.value.code == ProviderFailureCode.CLOSED

    asyncio.run(run())


def test_settings_are_explicit_disabled_by_default_and_hide_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("QUERYPILOT_LLM_ENABLED", "false")
    with pytest.raises(ProviderFailure) as disabled:
        ChatCompletionsProvider(ModelProviderSettings())
    assert disabled.value.code == ProviderFailureCode.DISABLED
    monkeypatch.setenv("QUERYPILOT_LLM_ENABLED", "true")
    monkeypatch.setenv("QUERYPILOT_LLM_PROVIDER", "openai")
    monkeypatch.setenv("QUERYPILOT_LLM_API_KEY", "synthetic-env-key")
    monkeypatch.setenv("QUERYPILOT_LLM_MODEL", "synthetic-model")
    configured = ModelProviderSettings()
    assert configured.api_key is not None
    assert configured.api_key.get_secret_value() == "synthetic-env-key"
    assert "synthetic-env-key" not in repr(configured)
    monkeypatch.setenv("QUERYPILOT_LLM_API_KEY", "must-not-echo\n")
    with pytest.raises(ValidationError) as invalid:
        ModelProviderSettings()
    assert "must-not-echo" not in str(invalid.value)


@pytest.mark.parametrize(
    "changes",
    [
        {"api_key": None},
        {"provider": None},
        {"model": None},
        {"provider": ProviderKind.AZURE_OPENAI, "azure_resource": None},
        {"provider": ProviderKind.AZURE_OPENAI, "azure_deployment": None},
        {"azure_resource": "host.invalid/path"},
        {"azure_deployment": "../escape"},
        {"deadline_seconds": float("inf")},
    ],
)
def test_enabled_configuration_rejects_missing_or_unsafe_fields(changes: dict[str, object]) -> None:
    values = settings().model_dump() | changes
    with pytest.raises(ValidationError):
        ModelProviderSettings.model_validate(values)


@pytest.mark.parametrize("status", [301, 307, 400, 401, 403, 429, 500, 503])
def test_http_rejections_never_follow_redirects_retry_or_echo_vendor_bodies(status: int) -> None:
    seen: list[httpx.Request] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return response(
            b"must-not-echo synthetic-provider-key", status, Location="https://evil.invalid"
        )

    async def run() -> None:
        async with ChatCompletionsProvider(
            settings(), transport=httpx.MockTransport(handle)
        ) as provider:
            with pytest.raises(ProviderFailure) as error:
                await provider.generate(model_request())
            assert error.value.http_status == status
            assert error.value.code == (
                ProviderFailureCode.RATE_LIMITED if status == 429 else ProviderFailureCode.REJECTED
            )
            assert error.value.usage is None
            assert "must-not-echo" not in str(error.value)
            assert "synthetic-provider-key" not in str(error.value)
        assert len(seen) == 1

    asyncio.run(run())


@pytest.mark.parametrize(
    ("data", "code", "known_usage"),
    [
        (b"not-json must-not-echo", ProviderFailureCode.RESPONSE_INVALID, False),
        (wire(root={"usage": None}), ProviderFailureCode.RESPONSE_INVALID, False),
        (wire(usage={"prompt_tokens": True}), ProviderFailureCode.RESPONSE_INVALID, False),
        (wire(usage={"total_tokens": 31}), ProviderFailureCode.RESPONSE_INVALID, False),
        (
            wire(usage={"completion_tokens": 65, "total_tokens": 85}),
            ProviderFailureCode.RESPONSE_INVALID,
            False,
        ),
        (wire(root={"choices": []}), ProviderFailureCode.RESPONSE_INVALID, False),
        (wire(message={"refusal": "must-not-echo"}), ProviderFailureCode.REFUSED, True),
        (wire(finish="content_filter"), ProviderFailureCode.REFUSED, True),
        (wire(finish="length"), ProviderFailureCode.INCOMPLETE, True),
        (wire(finish="tool_calls"), ProviderFailureCode.INCOMPLETE, True),
        (wire(message={"tool_calls": []}), ProviderFailureCode.RESPONSE_INVALID, True),
        (wire(message={"function_call": {}}), ProviderFailureCode.RESPONSE_INVALID, True),
        (wire(content='{"count":"3","explanation":"x"}'), ProviderFailureCode.OUTPUT_INVALID, True),
        (wire(content='{"count":3}'), ProviderFailureCode.OUTPUT_INVALID, True),
        (
            wire(content='{"count":3,"explanation":"x","extra":"must-not-echo"}'),
            ProviderFailureCode.OUTPUT_INVALID,
            True,
        ),
        (
            wire(content='{"count":3,"count":4,"explanation":"x"}'),
            ProviderFailureCode.OUTPUT_INVALID,
            True,
        ),
        (wire(content='{"count":NaN,"explanation":"x"}'), ProviderFailureCode.OUTPUT_INVALID, True),
    ],
)
def test_bad_untrusted_responses_fail_explicitly_without_losing_known_usage_or_echoing_input(
    data: bytes, code: ProviderFailureCode, known_usage: bool
) -> None:
    async def run() -> None:
        async with ChatCompletionsProvider(
            settings(), transport=httpx.MockTransport(lambda _: response(data))
        ) as provider:
            with pytest.raises(ProviderFailure) as error:
                await provider.generate(model_request())
            assert error.value.code == code
            assert error.value.usage == (TokenUsage(20, 10) if known_usage else None)
            assert "must-not-echo" not in str(error.value)

    asyncio.run(run())


def test_duplicate_wire_keys_are_not_normalized_into_trusted_token_accounting() -> None:
    data = wire().replace(b'"total_tokens":30', b'"total_tokens":30,"total_tokens":30')

    async def run() -> None:
        async with ChatCompletionsProvider(
            settings(), transport=httpx.MockTransport(lambda _: response(data))
        ) as provider:
            with pytest.raises(ProviderFailure) as error:
                await provider.generate(model_request())
            assert error.value.code == ProviderFailureCode.RESPONSE_INVALID

    asyncio.run(run())


@pytest.mark.parametrize(
    "change", ["schema-name", "instructions", "unicode", "boolean-tokens", "token-ceiling"]
)
def test_invalid_requests_never_touch_the_transport(change: str) -> None:
    initial = model_request()
    request = {
        "schema-name": replace(initial, schema_name="bad/name"),
        "instructions": replace(initial, instructions=""),
        "unicode": replace(initial, input_text="\ud800"),
        "boolean-tokens": replace(initial, max_output_tokens=True),
        "token-ceiling": replace(initial, max_output_tokens=4097),
    }[change]

    def handle(request: httpx.Request) -> httpx.Response:
        raise AssertionError("Unexpected provider call")

    async def run() -> None:
        async with ChatCompletionsProvider(
            settings(), transport=httpx.MockTransport(handle)
        ) as provider:
            with pytest.raises(ProviderFailure) as error:
                await provider.generate(request)
            assert error.value.code == ProviderFailureCode.REQUEST_INVALID

    asyncio.run(run())


def test_defaulted_or_non_strict_nested_schemas_are_rejected_before_provider_calls() -> None:
    class Defaulted(StructuredOutput):
        count: int = 0

    class Loose(BaseModel):
        count: int

    class Nested(StructuredOutput):
        item: Loose

    class NestedArray(StructuredOutput):
        items: list[Loose]

    def handle(request: httpx.Request) -> httpx.Response:
        raise AssertionError("Unexpected provider call")

    async def run() -> None:
        async with ChatCompletionsProvider(
            settings(), transport=httpx.MockTransport(handle)
        ) as provider:
            for output_type in (Defaulted, Nested, NestedArray):
                request = StructuredRequest("invalid_v1", output_type, "System", "Question", 64)
                with pytest.raises(ProviderFailure) as error:
                    await provider.generate(request)
                assert error.value.code == ProviderFailureCode.REQUEST_INVALID

    asyncio.run(run())


def test_schema_keyword_property_names_are_data_not_schema_instructions() -> None:
    class NamedAnswer(StructuredOutput):
        reference: str = Field(alias="$ref")
        kind: str = Field(alias="type")

    def handle(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        properties = body["response_format"]["json_schema"]["schema"]["properties"]
        assert properties["$ref"]["type"] == "string"
        return response(wire(content='{"$ref":"synthetic-reference","type":"object"}'))

    async def run() -> None:
        async with ChatCompletionsProvider(
            settings(), transport=httpx.MockTransport(handle)
        ) as provider:
            request = StructuredRequest("names_v1", NamedAnswer, "System", "Question", 64)
            result = await provider.generate(request)
            assert result.value.reference == "synthetic-reference"
            assert result.value.kind == "object"

    asyncio.run(run())


def test_exact_utf8_request_byte_ceiling_is_not_a_character_count() -> None:
    initial = replace(model_request(), input_text="x" * 32768)
    difference = 65536 - len(_payload(initial, settings()))
    assert 0 < difference < 32768
    maximum = replace(initial, input_text="\u00e9" * difference + "x" * (32768 - difference))
    oversized = replace(
        initial, input_text="\u00e9" * (difference + 1) + "x" * (32767 - difference)
    )
    seen: list[int] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(len(request.content))
        return response(wire())

    async def run() -> None:
        async with ChatCompletionsProvider(
            settings(), transport=httpx.MockTransport(handle)
        ) as provider:
            await provider.generate(maximum)
            with pytest.raises(ProviderFailure) as error:
                await provider.generate(oversized)
            assert error.value.code == ProviderFailureCode.REQUEST_INVALID
        assert seen == [65536]

    asyncio.run(run())


@pytest.mark.parametrize("overflow", [0, 1])
def test_exact_raw_response_byte_ceiling(overflow: int) -> None:
    overhead = len(wire(root={"padding": ""}))
    data = wire(root={"padding": "x" * (1048576 - overhead + overflow)})
    assert len(data) == 1048576 + overflow

    async def run() -> None:
        async with ChatCompletionsProvider(
            settings(), transport=httpx.MockTransport(lambda _: response(data))
        ) as provider:
            if overflow:
                with pytest.raises(ProviderFailure) as error:
                    await provider.generate(model_request())
                assert error.value.code == ProviderFailureCode.RESPONSE_LIMIT
            else:
                assert (await provider.generate(model_request())).value.count == 3

    asyncio.run(run())


@pytest.mark.parametrize("headers", [{"Content-Type": "text/html"}, {"Content-Encoding": "gzip"}])
def test_incompatible_or_compressed_response_is_never_decoded(headers: dict[str, str]) -> None:
    async def run() -> None:
        async with ChatCompletionsProvider(
            settings(), transport=httpx.MockTransport(lambda _: response(wire(), **headers))
        ) as provider:
            with pytest.raises(ProviderFailure) as error:
                await provider.generate(model_request())
            assert error.value.code == ProviderFailureCode.RESPONSE_INVALID

    asyncio.run(run())


@pytest.mark.parametrize(
    ("error_type", "expected_code"),
    [
        (httpx.ConnectError, ProviderFailureCode.TRANSPORT),
        (httpx.ReadTimeout, ProviderFailureCode.TIMEOUT),
        (httpx.PoolTimeout, ProviderFailureCode.TIMEOUT),
    ],
)
def test_transport_errors_are_sanitized_and_never_automatically_retried(
    error_type: type[httpx.RequestError], expected_code: ProviderFailureCode
) -> None:
    calls = 0

    def handle(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise error_type("must-not-echo synthetic-provider-key", request=request)

    async def run() -> None:
        async with ChatCompletionsProvider(
            settings(), transport=httpx.MockTransport(handle)
        ) as provider:
            with pytest.raises(ProviderFailure) as error:
                await provider.generate(model_request())
            assert error.value.code == expected_code
            assert error.value.usage is None and "must-not-echo" not in str(error.value)
        assert calls == 1

    asyncio.run(run())


def test_outer_deadline_and_caller_cancellation_close_stream_without_retrying() -> None:
    class WaitingStream(httpx.AsyncByteStream):
        closed: ClassVar[list[bool]] = []
        entered: ClassVar[asyncio.Event]

        async def __aiter__(self) -> AsyncIterator[bytes]:
            self.entered.set()
            await asyncio.Event().wait()
            yield b""

        async def aclose(self) -> None:
            self.closed.append(True)

    async def run() -> None:
        calls = 0
        WaitingStream.entered = asyncio.Event()

        def handle(request: httpx.Request) -> httpx.Response:
            nonlocal calls
            calls += 1
            return httpx.Response(
                200, headers={"Content-Type": "application/json"}, stream=WaitingStream()
            )

        async with ChatCompletionsProvider(
            settings(deadline=0.05), transport=httpx.MockTransport(handle)
        ) as provider:
            with pytest.raises(ProviderFailure) as error:
                await provider.generate(model_request())
            assert error.value.code == ProviderFailureCode.TIMEOUT
        WaitingStream.entered.clear()
        async with ChatCompletionsProvider(
            settings(), transport=httpx.MockTransport(handle)
        ) as provider:
            task = asyncio.create_task(provider.generate(model_request()))
            await asyncio.wait_for(WaitingStream.entered.wait(), timeout=1)
            task.cancel()
            with pytest.raises(asyncio.CancelledError):
                await task
        assert calls == 2 and WaitingStream.closed == [True, True]

    asyncio.run(run())
