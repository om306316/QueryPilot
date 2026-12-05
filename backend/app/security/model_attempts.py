from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from ai_engine.providers.contracts import ProviderFailureCode
from ai_engine.providers.settings import ProviderKind
from backend.app.security.authorization import AccessDenied


class ModelAttemptAction(StrEnum):
    RESERVED = "analysis.model.reserved"
    OBSERVED = "analysis.model.observed"


class ModelBudgetReason(StrEnum):
    CALL_LIMIT = "call_limit"
    TOKEN_LIMIT = "token_limit"
    USAGE_UNKNOWN = "usage_unknown"


class ModelBudgetBlocked(Exception):
    def __init__(self, reason: ModelBudgetReason) -> None:
        self.reason = reason
        super().__init__(f"Model reservation blocked: {reason.value}.")


class ModelAttemptUnavailable(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Model attempt is unavailable.")


class ModelAccountingConflict(Exception):
    def __init__(self) -> None:
        super().__init__("Model accounting observation conflicts with its reservation or history.")


class _Value(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)


class ModelAttemptSpec(_Value):
    provider: ProviderKind
    model_reference: str = Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$", repr=False)
    requested_output_tokens: int = Field(ge=1, le=4096)


class ModelObservation(_Value):
    outcome: Literal["succeeded", "failed", "cancelled"]
    failure_code: ProviderFailureCode | None = None
    input_tokens: int | None = Field(default=None, ge=0, le=100_000_000)
    output_tokens: int | None = Field(default=None, ge=0, le=100_000_000)

    @model_validator(mode="after")
    def coherent_observation(self) -> Self:
        if (
            (self.input_tokens is None) != (self.output_tokens is None)
            or (self.outcome == "failed") != (self.failure_code is not None)
            or (self.outcome == "succeeded" and self.input_tokens is None)
        ):
            raise ValueError("Model observation must distinguish failure and known/unknown usage")
        return self


@dataclass(frozen=True)
class ModelReservation:
    id: UUID
    job_id: UUID
    number: int
    created_at: datetime


@dataclass(frozen=True)
class ModelUsageSnapshot:
    reserved_calls: int
    known_input_tokens: int
    known_output_tokens: int
    fully_observed: bool
