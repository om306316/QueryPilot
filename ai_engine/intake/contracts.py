import json
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from ai_engine.analytics.calendar import CompleteMonthWindow, complete_calendar_months
from ai_engine.providers.contracts import ProviderFailureCode, StructuredOutput

Identifier = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,63}$")]
Currency = Annotated[str, Field(pattern=r"^[A-Z]{3}$")]


class _Value(BaseModel):
    model_config = ConfigDict(
        strict=True, frozen=True, extra="forbid", hide_input_in_errors=True, allow_inf_nan=False
    )


class MetricDefinition(_Value):
    id: Identifier
    revision: int = Field(ge=1)
    description: str = Field(min_length=1, max_length=512, repr=False)
    currency: Currency
    dimensions: tuple[Identifier, ...] = Field(max_length=4)

    @model_validator(mode="after")
    def unique_dimensions(self) -> Self:
        if len(set(self.dimensions)) != len(self.dimensions):
            raise ValueError("Metric dimensions must be unique")
        return self


class IntakeInput(_Value):
    question: str = Field(min_length=1, max_length=8192, repr=False)
    metrics: tuple[MetricDefinition, ...] = Field(min_length=1, max_length=8, repr=False)
    reference_clock: AwareDatetime
    timezone: str = Field(min_length=1, max_length=128)

    def context_json(self) -> str:
        return json.dumps(
            {
                "question": self.question,
                "metrics": [metric.model_dump(mode="json") for metric in self.metrics],
                "reference_clock": self.reference_clock.isoformat(),
                "timezone": self.timezone,
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )

    @model_validator(mode="after")
    def bounded_context(self) -> Self:
        if not self.question.strip() or len({metric.id for metric in self.metrics}) != len(
            self.metrics
        ):
            raise ValueError("Question and metric inventory must be explicit and unique")
        context = self.context_json()
        if (
            any(0xD800 <= ord(character) <= 0xDFFF for character in context)
            or len(context.encode("utf-8")) > 24576
        ):
            raise ValueError("Unsupported intake context encoding or byte size")
        complete_calendar_months(
            reference_clock=self.reference_clock, timezone=self.timezone, count=1
        )
        return self


class IntakeBudget(_Value):
    max_model_calls: int = Field(default=2, ge=1, le=2)
    max_reported_tokens: int = Field(default=8192, ge=1, le=32768)
    deadline_seconds: float = Field(default=30.0, ge=0.01, le=120.0)


class QuestionClass(StrEnum):
    RETRIEVAL = "retrieval"
    AGGREGATION = "aggregation"
    COMPARISON = "comparison"
    TREND = "trend"
    ANOMALY = "anomaly"
    FORECAST = "forecast"
    EXPLORATION = "exploration"
    MUTATION = "mutation"
    UNKNOWN = "unknown"


class Classification(StructuredOutput):
    question_class: QuestionClass


class ClarificationField(StrEnum):
    QUESTION = "question"
    METRIC = "metric"
    PERIOD = "period"
    CURRENCY = "currency"
    DIMENSION = "dimension"
    FILTER = "filter"
    COMPARISON = "comparison"
    TIMEZONE = "timezone"


class IntentProposal(StructuredOutput):
    metric_ids: list[Identifier] = Field(min_length=0, max_length=4)
    dimensions: list[Identifier] = Field(min_length=0, max_length=4)
    currency: Currency | None
    period: Literal[
        "last_complete_month",
        "last_two_complete_months",
        "last_six_complete_months",
        "unresolved",
    ]
    unresolved: list[ClarificationField] = Field(min_length=0, max_length=8)
    requires_filter: bool


class UsageLedger(_Value):
    known_input_tokens: int = Field(default=0, ge=0)
    known_output_tokens: int = Field(default=0, ge=0)
    fully_observed: bool = True


class MetricReference(_Value):
    id: Identifier
    revision: int = Field(ge=1)


class IntentCandidate(_Value):
    metrics: tuple[MetricReference, ...]
    dimensions: tuple[Identifier, ...]
    currency: Currency
    calendar: CompleteMonthWindow


class IntakeStatus(StrEnum):
    CANDIDATE = "candidate"
    CLARIFICATION = "clarification"
    REJECTED = "rejected"
    UNSUPPORTED = "unsupported"
    FAILED = "failed"


class IntakeFailure(StrEnum):
    PROVIDER = "provider"
    DEADLINE = "deadline"
    CALL_BUDGET = "call_budget"
    TOKEN_BUDGET = "token_budget"


class IntakeOutcome(_Value):
    prompt_version: Literal["intake-v1"] = "intake-v1"
    status: IntakeStatus
    question_class: QuestionClass | None
    candidate: IntentCandidate | None = Field(default=None, repr=False)
    clarification: tuple[ClarificationField, ...] = ()
    failure: IntakeFailure | None = None
    provider_failure: ProviderFailureCode | None = None
    calls: int = Field(ge=0, le=2)
    usage: UsageLedger

    @model_validator(mode="after")
    def coherent_outcome(self) -> Self:
        if (
            (self.status == IntakeStatus.CANDIDATE) != (self.candidate is not None)
            or (self.status == IntakeStatus.CLARIFICATION) != bool(self.clarification)
            or (self.status == IntakeStatus.FAILED) != (self.failure is not None)
            or (self.provider_failure is not None and self.failure != IntakeFailure.PROVIDER)
        ):
            raise ValueError("Inconsistent intake outcome")
        return self
