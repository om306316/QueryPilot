from dataclasses import dataclass, field
from enum import StrEnum
from typing import Protocol, TypeVar

from pydantic import BaseModel, ConfigDict

MAX_MODEL_REQUEST_BYTES = 65536
MAX_MODEL_RESPONSE_BYTES = 1048576
MAX_MODEL_OUTPUT_TOKENS = 4096


class StructuredOutput(BaseModel):
    model_config = ConfigDict(
        extra="forbid", strict=True, hide_input_in_errors=True, frozen=True, allow_inf_nan=False
    )


Output = TypeVar("Output", bound=StructuredOutput)


@dataclass(frozen=True)
class StructuredRequest[Output: StructuredOutput]:
    schema_name: str
    output_type: type[Output]
    instructions: str = field(repr=False)
    input_text: str = field(repr=False)
    max_output_tokens: int


@dataclass(frozen=True)
class TokenUsage:
    input_tokens: int
    output_tokens: int


@dataclass(frozen=True)
class StructuredReply[Output: StructuredOutput]:
    value: Output = field(repr=False)
    usage: TokenUsage
    model: str


class ProviderFailureCode(StrEnum):
    DISABLED = "disabled"
    CLOSED = "closed"
    REQUEST_INVALID = "request_invalid"
    TRANSPORT = "transport"
    TIMEOUT = "timeout"
    RATE_LIMITED = "rate_limited"
    REJECTED = "rejected"
    RESPONSE_INVALID = "response_invalid"
    OUTPUT_INVALID = "output_invalid"
    REFUSED = "refused"
    INCOMPLETE = "incomplete"
    RESPONSE_LIMIT = "response_limit"


class ProviderFailure(Exception):
    def __init__(
        self,
        code: ProviderFailureCode,
        *,
        usage: TokenUsage | None = None,
        http_status: int | None = None,
    ) -> None:
        self.code = code
        self.usage = usage
        self.http_status = http_status
        super().__init__(f"Model provider failed: {code.value}.")


class StructuredProvider(Protocol):
    async def generate(self, request: StructuredRequest[Output]) -> StructuredReply[Output]: ...
