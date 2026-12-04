import asyncio
import json
import re
from types import TracebackType
from typing import NoReturn, Self

import httpx
from pydantic import BaseModel, ConfigDict, Field, JsonValue

from ai_engine.providers.contracts import (
    MAX_MODEL_OUTPUT_TOKENS,
    MAX_MODEL_REQUEST_BYTES,
    MAX_MODEL_RESPONSE_BYTES,
    Output,
    ProviderFailure,
    ProviderFailureCode,
    StructuredOutput,
    StructuredReply,
    StructuredRequest,
    TokenUsage,
)
from ai_engine.providers.settings import ModelProviderSettings, ProviderKind


class _WireModel(BaseModel):
    model_config = ConfigDict(strict=True, hide_input_in_errors=True)


class _Usage(_WireModel):
    prompt_tokens: int = Field(ge=0, le=100_000_000)
    completion_tokens: int = Field(ge=0, le=100_000_000)
    total_tokens: int = Field(ge=0, le=200_000_000)


class _Message(_WireModel):
    content: str | None = None
    refusal: str | None = None
    tool_calls: list[JsonValue] | None = None
    function_call: dict[str, JsonValue] | None = None


class _Choice(_WireModel):
    finish_reason: str
    message: _Message


class _Response(_WireModel):
    model: str = Field(min_length=1, max_length=256)
    choices: list[_Choice] = Field(min_length=1, max_length=1)
    usage: _Usage


def _unique_pairs(pairs: list[tuple[str, JsonValue]]) -> dict[str, JsonValue]:
    result: dict[str, JsonValue] = {}
    for name, value in pairs:
        if name in result:
            raise ValueError("Duplicate JSON key")
        result[name] = value
    return result


def _invalid_constant(value: str) -> NoReturn:
    raise ValueError("Nonfinite JSON constant")


def _strict_json(data: bytes | str) -> None:
    json.loads(data, object_pairs_hook=_unique_pairs, parse_constant=_invalid_constant)


def _strict_schema(value: object) -> None:
    if not isinstance(value, dict):
        raise ProviderFailure(ProviderFailureCode.REQUEST_INVALID)
    if "$ref" in value and (
        not isinstance(value["$ref"], str) or not value["$ref"].startswith("#/$defs/")
    ):
        raise ProviderFailure(ProviderFailureCode.REQUEST_INVALID)
    if value.get("type") == "object" and (
        value.get("additionalProperties") is not False
        or not isinstance(value.get("properties"), dict)
        or not isinstance(value.get("required"), list)
        or any(type(name) is not str for name in value["required"])
        or len(set(value["required"])) != len(value["required"])
        or set(value["required"]) != set(value["properties"])
    ):
        raise ProviderFailure(ProviderFailureCode.REQUEST_INVALID)
    for keyword in ("properties", "$defs"):
        if keyword in value:
            if not isinstance(value[keyword], dict):
                raise ProviderFailure(ProviderFailureCode.REQUEST_INVALID)
            for nested in value[keyword].values():
                _strict_schema(nested)
    for keyword in ("items", "not"):
        if keyword in value:
            _strict_schema(value[keyword])
    for keyword in ("anyOf", "allOf", "oneOf", "prefixItems"):
        if keyword in value:
            if not isinstance(value[keyword], list):
                raise ProviderFailure(ProviderFailureCode.REQUEST_INVALID)
            for nested in value[keyword]:
                _strict_schema(nested)


def _payload(request: StructuredRequest[Output], settings: ModelProviderSettings) -> bytes:
    if (
        not isinstance(request.schema_name, str)
        or re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,63}", request.schema_name, re.ASCII) is None
        or not isinstance(request.output_type, type)
        or not issubclass(request.output_type, StructuredOutput)
        or not isinstance(request.instructions, str)
        or not 1 <= len(request.instructions) <= 8192
        or not isinstance(request.input_text, str)
        or not 1 <= len(request.input_text) <= 32768
        or type(request.max_output_tokens) is not int
        or not 1 <= request.max_output_tokens <= MAX_MODEL_OUTPUT_TOKENS
        or any(
            0xD800 <= ord(character) <= 0xDFFF
            for character in request.instructions + request.input_text
        )
    ):
        raise ProviderFailure(ProviderFailureCode.REQUEST_INVALID)
    schema = request.output_type.model_json_schema()
    if schema.get("type") != "object":
        raise ProviderFailure(ProviderFailureCode.REQUEST_INVALID)
    _strict_schema(schema)
    body = {
        "messages": [
            {"role": "system", "content": request.instructions},
            {"role": "user", "content": request.input_text},
        ],
        "response_format": {
            "type": "json_schema",
            "json_schema": {"name": request.schema_name, "strict": True, "schema": schema},
        },
        "max_completion_tokens": request.max_output_tokens,
        "stream": False,
        "n": 1,
    }
    if settings.provider == ProviderKind.OPENAI:
        body["model"] = settings.model
    payload = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(payload) > MAX_MODEL_REQUEST_BYTES:
        raise ProviderFailure(ProviderFailureCode.REQUEST_INVALID)
    return payload


def _reply(data: bytes, request: StructuredRequest[Output]) -> StructuredReply[Output]:
    try:
        _strict_json(data)
        response = _Response.model_validate_json(data, strict=True)
    except (ValueError, RecursionError):
        raise ProviderFailure(ProviderFailureCode.RESPONSE_INVALID) from None
    usage = TokenUsage(response.usage.prompt_tokens, response.usage.completion_tokens)
    if (
        response.usage.total_tokens != usage.input_tokens + usage.output_tokens
        or usage.output_tokens > request.max_output_tokens
    ):
        raise ProviderFailure(ProviderFailureCode.RESPONSE_INVALID)
    choice = response.choices[0]
    if choice.message.refusal is not None or choice.finish_reason == "content_filter":
        raise ProviderFailure(ProviderFailureCode.REFUSED, usage=usage)
    if choice.finish_reason != "stop":
        raise ProviderFailure(ProviderFailureCode.INCOMPLETE, usage=usage)
    if (
        choice.message.content is None
        or choice.message.tool_calls is not None
        or choice.message.function_call is not None
    ):
        raise ProviderFailure(ProviderFailureCode.RESPONSE_INVALID, usage=usage)
    try:
        _strict_json(choice.message.content)
        value = request.output_type.model_validate_json(choice.message.content, strict=True)
    except (ValueError, RecursionError):
        raise ProviderFailure(ProviderFailureCode.OUTPUT_INVALID, usage=usage) from None
    return StructuredReply(value, usage, response.model)


class ChatCompletionsProvider:
    """Explicit OpenAI/Azure protocol adapter; no tools, retries or connector access."""

    def __init__(
        self,
        settings: ModelProviderSettings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not settings.enabled:
            raise ProviderFailure(ProviderFailureCode.DISABLED)
        if settings.api_key is None:
            raise ProviderFailure(ProviderFailureCode.REQUEST_INVALID)
        self._settings = settings
        self._headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        }
        if settings.provider == ProviderKind.OPENAI:
            self._url = "https://api.openai.com/v1/chat/completions"
            self._headers["Authorization"] = f"Bearer {settings.api_key.get_secret_value()}"
        elif settings.provider == ProviderKind.AZURE_OPENAI:
            self._url = (
                f"https://{settings.azure_resource}.openai.azure.com/openai/deployments/"
                f"{settings.azure_deployment}/chat/completions"
                f"?api-version={settings.azure_api_version}"
            )
            self._headers["api-key"] = settings.api_key.get_secret_value()
        else:
            raise ProviderFailure(ProviderFailureCode.REQUEST_INVALID)
        self._client = httpx.AsyncClient(
            transport=transport,
            trust_env=False,
            follow_redirects=False,
            timeout=httpx.Timeout(
                settings.deadline_seconds, connect=min(5, settings.deadline_seconds)
            ),
            limits=httpx.Limits(max_connections=4, max_keepalive_connections=2),
        )

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(
        self,
        exception_type: type[BaseException] | None,
        exception: BaseException | None,
        traceback: TracebackType | None,
    ) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def generate(self, request: StructuredRequest[Output]) -> StructuredReply[Output]:
        if self._client.is_closed:
            raise ProviderFailure(ProviderFailureCode.CLOSED)
        payload = _payload(request, self._settings)
        try:
            async with asyncio.timeout(self._settings.deadline_seconds):
                async with self._client.stream(
                    "POST", self._url, headers=self._headers, content=payload
                ) as response:
                    if response.status_code != 200:
                        code = (
                            ProviderFailureCode.RATE_LIMITED
                            if response.status_code == 429
                            else ProviderFailureCode.REJECTED
                        )
                        raise ProviderFailure(code, http_status=response.status_code)
                    if (
                        response.headers.get("content-type", "").split(";")[0].strip().lower()
                        != "application/json"
                        or response.headers.get("content-encoding", "identity").lower()
                        != "identity"
                    ):
                        raise ProviderFailure(ProviderFailureCode.RESPONSE_INVALID)
                    chunks: list[bytes] = []
                    total = 0
                    async for chunk in response.aiter_raw():
                        total += len(chunk)
                        if total > MAX_MODEL_RESPONSE_BYTES:
                            raise ProviderFailure(ProviderFailureCode.RESPONSE_LIMIT)
                        chunks.append(chunk)
                    return _reply(b"".join(chunks), request)
        except (TimeoutError, httpx.TimeoutException):
            raise ProviderFailure(ProviderFailureCode.TIMEOUT) from None
        except httpx.RequestError:
            raise ProviderFailure(ProviderFailureCode.TRANSPORT) from None
