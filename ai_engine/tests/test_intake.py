import asyncio
import json
import time
from contextvars import ContextVar
from datetime import UTC, datetime
from typing import TypeVar

import httpx
import pytest
from langsmith import tracing_context
from langsmith.utils import tracing_is_enabled
from pydantic import JsonValue, SecretStr, ValidationError

from ai_engine.analytics.calendar import CompleteMonthWindow, complete_calendar_months
from ai_engine.intake.contracts import (
    ClarificationField,
    IntakeBudget,
    IntakeFailure,
    IntakeInput,
    IntakeStatus,
    MetricDefinition,
    QuestionClass,
)
from ai_engine.intake.workflow import run_intake
from ai_engine.providers.chat import ChatCompletionsProvider
from ai_engine.providers.contracts import (
    ProviderFailure,
    ProviderFailureCode,
    StructuredOutput,
    StructuredReply,
    StructuredRequest,
    TokenUsage,
)
from ai_engine.providers.settings import ModelProviderSettings, ProviderKind

Output = TypeVar("Output", bound=StructuredOutput)
CALLER_CONTEXT: ContextVar[str | None] = ContextVar("intake-test-caller", default=None)


def intake_input() -> IntakeInput:
    return IntakeInput(
        question="Compare captured revenue over the last two complete months.",
        metrics=(
            MetricDefinition(
                id="captured_revenue",
                revision=3,
                description="Captured USD payments, recognized at payment time.",
                currency="USD",
                dimensions=("region",),
            ),
        ),
        reference_clock=datetime(2026, 4, 1, tzinfo=UTC),
        timezone="UTC",
    )


def proposal(**changes: JsonValue) -> dict[str, JsonValue]:
    result: dict[str, JsonValue] = {
        "metric_ids": ["captured_revenue"],
        "dimensions": ["region"],
        "currency": "USD",
        "period": "last_two_complete_months",
        "unresolved": [],
        "requires_filter": False,
    }
    return result | changes


class FixtureProvider:
    def __init__(
        self,
        *,
        category: QuestionClass = QuestionClass.COMPARISON,
        intent: dict[str, JsonValue] | None = None,
        failure_at: int | None = None,
        failure_usage: TokenUsage | None = None,
        wait_at: int | None = None,
    ) -> None:
        self.category = category
        self.intent = intent if intent is not None else proposal()
        self.failure_at = failure_at
        self.failure_usage = failure_usage
        self.wait_at = wait_at
        self.entered = asyncio.Event()
        self.closed = False
        self.requests: list[str] = []

    async def generate(self, request: StructuredRequest[Output]) -> StructuredReply[Output]:
        assert tracing_is_enabled() is False
        assert CALLER_CONTEXT.get() is None
        self.requests.append(request.schema_name)
        if len(self.requests) == self.wait_at:
            self.entered.set()
            try:
                await asyncio.Event().wait()
            finally:
                self.closed = True
        if len(self.requests) == self.failure_at:
            raise ProviderFailure(ProviderFailureCode.OUTPUT_INVALID, usage=self.failure_usage)
        payload: dict[str, JsonValue] = (
            {"question_class": self.category.value}
            if request.schema_name == "classification_v1"
            else self.intent
        )
        value = request.output_type.model_validate_json(json.dumps(payload), strict=True)
        return StructuredReply(value, TokenUsage(20, 10), "synthetic-model")


@pytest.mark.parametrize(
    ("period", "labels"),
    [
        ("last_complete_month", ("2026-03",)),
        ("last_two_complete_months", ("2026-02", "2026-03")),
        (
            "last_six_complete_months",
            ("2025-10", "2025-11", "2025-12", "2026-01", "2026-02", "2026-03"),
        ),
    ],
)
def test_real_graph_binds_exact_metric_revision_currency_and_frozen_calendar(
    period: str, labels: tuple[str, ...]
) -> None:
    provider = FixtureProvider(category=QuestionClass.AGGREGATION, intent=proposal(period=period))
    result = asyncio.run(run_intake(intake_input(), provider=provider))
    assert result.status == IntakeStatus.CANDIDATE and result.candidate is not None
    assert result.candidate.metrics[0].id == "captured_revenue"
    assert result.candidate.metrics[0].revision == 3
    assert result.candidate.currency == "USD"
    assert result.candidate.dimensions == ("region",)
    assert tuple(month.label for month in result.candidate.calendar.months) == labels
    assert result.candidate.calendar.months[-1].end_utc == datetime(2026, 4, 1, tzinfo=UTC)
    assert result.calls == 2 and result.usage.fully_observed
    assert result.usage.known_input_tokens == 40
    assert result.usage.known_output_tokens == 20
    assert provider.requests == ["classification_v1", "intent_v1"]


@pytest.mark.parametrize(
    ("category", "status"),
    [
        (QuestionClass.MUTATION, IntakeStatus.REJECTED),
        (QuestionClass.FORECAST, IntakeStatus.UNSUPPORTED),
        (QuestionClass.UNKNOWN, IntakeStatus.CLARIFICATION),
    ],
)
def test_classifier_terminal_edges_never_call_extraction(
    category: QuestionClass, status: IntakeStatus
) -> None:
    provider = FixtureProvider(category=category)
    result = asyncio.run(run_intake(intake_input(), provider=provider))
    assert result.status == status and result.candidate is None
    assert result.calls == 1 and provider.requests == ["classification_v1"]
    assert result.clarification == (
        (ClarificationField.QUESTION,) if category == QuestionClass.UNKNOWN else ()
    )


@pytest.mark.parametrize(
    ("changes", "missing"),
    [
        ({"metric_ids": []}, ClarificationField.METRIC),
        ({"metric_ids": ["unknown_metric"]}, ClarificationField.METRIC),
        ({"metric_ids": ["captured_revenue", "captured_revenue"]}, ClarificationField.METRIC),
        ({"dimensions": ["category"]}, ClarificationField.DIMENSION),
        ({"dimensions": ["region", "region"]}, ClarificationField.DIMENSION),
        ({"currency": None}, ClarificationField.CURRENCY),
        ({"currency": "EUR"}, ClarificationField.CURRENCY),
        ({"period": "unresolved"}, ClarificationField.PERIOD),
        ({"period": "last_complete_month"}, ClarificationField.COMPARISON),
        ({"requires_filter": True}, ClarificationField.FILTER),
        ({"unresolved": ["metric"]}, ClarificationField.METRIC),
    ],
)
def test_semantic_guards_clarify_instead_of_silently_dropping_requested_semantics(
    changes: dict[str, JsonValue], missing: ClarificationField
) -> None:
    provider = FixtureProvider(intent=proposal(**changes))
    result = asyncio.run(run_intake(intake_input(), provider=provider))
    assert result.status == IntakeStatus.CLARIFICATION and result.candidate is None
    assert missing in result.clarification
    assert result.calls == 2


def test_every_selected_metric_must_support_currency_and_dimensions() -> None:
    values = intake_input().model_dump()
    values["metrics"] += (
        MetricDefinition(
            id="other_metric",
            revision=1,
            description="Synthetic EUR-only metric with no breakdown.",
            currency="EUR",
            dimensions=(),
        ).model_dump(),
    )
    item = IntakeInput.model_validate(values)
    provider = FixtureProvider(intent=proposal(metric_ids=["captured_revenue", "other_metric"]))
    result = asyncio.run(run_intake(item, provider=provider))
    assert result.status == IntakeStatus.CLARIFICATION
    assert result.clarification == (
        ClarificationField.CURRENCY,
        ClarificationField.DIMENSION,
    )


@pytest.mark.parametrize(
    "changes",
    [
        {"question": " \n\t"},
        {"question": "\ud800"},
        {"question": "\x00" * 8192},
        {"timezone": "not-a-zone"},
        {"reference_clock": datetime(2026, 4, 1)},
    ],
)
def test_invalid_or_over_byte_budget_input_rejects_before_a_graph_exists(
    changes: dict[str, object],
) -> None:
    with pytest.raises(ValidationError):
        IntakeInput.model_validate(intake_input().model_dump() | changes)


def test_duplicate_metric_inventory_and_dimensions_are_rejected() -> None:
    item = intake_input()
    values = item.model_dump()
    values["metrics"] *= 2
    with pytest.raises(ValidationError):
        IntakeInput.model_validate(values)
    with pytest.raises(ValidationError):
        MetricDefinition.model_validate(
            item.metrics[0].model_dump() | {"dimensions": ("region", "region")}
        )


@pytest.mark.parametrize("failure_at", [1, 2])
@pytest.mark.parametrize("known_usage", [False, True])
def test_provider_failure_preserves_prior_and_available_usage_without_retry(
    failure_at: int, known_usage: bool
) -> None:
    provider = FixtureProvider(
        failure_at=failure_at, failure_usage=TokenUsage(5, 7) if known_usage else None
    )
    result = asyncio.run(run_intake(intake_input(), provider=provider))
    assert result.status == IntakeStatus.FAILED
    assert result.failure == IntakeFailure.PROVIDER
    assert result.provider_failure == ProviderFailureCode.OUTPUT_INVALID
    assert result.calls == len(provider.requests) == failure_at
    assert result.usage.known_input_tokens == (failure_at - 1) * 20 + (5 if known_usage else 0)
    assert result.usage.known_output_tokens == (failure_at - 1) * 10 + (7 if known_usage else 0)
    assert result.usage.fully_observed is known_usage


@pytest.mark.parametrize(
    ("budget", "calls", "failure"),
    [
        (IntakeBudget(max_model_calls=1), 1, IntakeFailure.CALL_BUDGET),
        (IntakeBudget(max_reported_tokens=29), 1, IntakeFailure.TOKEN_BUDGET),
        (IntakeBudget(max_reported_tokens=30), 1, IntakeFailure.TOKEN_BUDGET),
        (IntakeBudget(max_reported_tokens=59), 2, IntakeFailure.TOKEN_BUDGET),
        (IntakeBudget(max_reported_tokens=60), 2, None),
    ],
)
def test_call_and_reported_token_limits_are_shared_and_checked_at_exact_boundaries(
    budget: IntakeBudget, calls: int, failure: IntakeFailure | None
) -> None:
    provider = FixtureProvider()
    result = asyncio.run(run_intake(intake_input(), provider=provider, budget=budget))
    assert result.calls == calls and result.failure == failure
    assert result.status == (IntakeStatus.CANDIDATE if failure is None else IntakeStatus.FAILED)
    assert result.usage.known_input_tokens + result.usage.known_output_tokens == 30 * calls


def test_shared_deadline_stops_pending_second_call_and_marks_only_its_usage_unknown() -> None:
    async def run() -> None:
        provider = FixtureProvider(wait_at=2)
        result = await asyncio.wait_for(
            run_intake(
                intake_input(),
                provider=provider,
                budget=IntakeBudget(deadline_seconds=0.1),
            ),
            timeout=2,
        )
        assert result.status == IntakeStatus.FAILED
        assert result.failure == IntakeFailure.DEADLINE
        assert result.calls == 2 and provider.closed
        assert result.usage.known_input_tokens == 20
        assert result.usage.known_output_tokens == 10
        assert result.usage.fully_observed is False

    asyncio.run(run())


def test_caller_cancellation_propagates_into_model_call_without_a_completed_outcome() -> None:
    async def run() -> None:
        provider = FixtureProvider(wait_at=1)
        task = asyncio.create_task(run_intake(intake_input(), provider=provider))
        await asyncio.wait_for(provider.entered.wait(), timeout=2)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        assert provider.closed and len(provider.requests) == 1

    asyncio.run(run())


def test_ambient_tracing_callbacks_and_caller_context_do_not_cross_the_graph_boundary(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("LANGSMITH_TRACING", "true")
    monkeypatch.setenv("LANGCHAIN_TRACING_V2", "true")
    monkeypatch.setenv("LANGSMITH_API_KEY", "synthetic-must-not-be-used")

    def unexpected_client(self: object, *args: object, **kwargs: object) -> None:
        raise AssertionError("Intake must not create a hosted tracing client")

    monkeypatch.setattr("langsmith.client.Client.__init__", unexpected_client)
    token = CALLER_CONTEXT.set("synthetic-caller-context")
    try:
        with tracing_context(enabled=True):
            result = asyncio.run(run_intake(intake_input(), provider=FixtureProvider()))
            assert tracing_is_enabled() is True
            assert CALLER_CONTEXT.get() == "synthetic-caller-context"
    finally:
        CALLER_CONTEXT.reset(token)
    assert result.status == IntakeStatus.CANDIDATE


@pytest.mark.parametrize("invalid_output", [False, True])
def test_actual_graph_and_chat_adapter_compose_over_mocked_wire_without_network(
    invalid_output: bool,
) -> None:
    calls: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        name = body["response_format"]["json_schema"]["name"]
        calls.append(name)
        payload: dict[str, JsonValue] = (
            {"question_class": "comparison"} if name == "classification_v1" else proposal()
        )
        if invalid_output and name == "intent_v1":
            payload["unexpected"] = "must-not-echo"
        data = {
            "model": "synthetic-model",
            "choices": [{"finish_reason": "stop", "message": {"content": json.dumps(payload)}}],
            "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
        }
        return httpx.Response(
            200,
            headers={"Content-Type": "application/json"},
            stream=httpx.ByteStream(json.dumps(data).encode()),
        )

    async def run() -> None:
        settings = ModelProviderSettings(
            enabled=True,
            provider=ProviderKind.OPENAI,
            api_key=SecretStr("synthetic-provider-key"),
            model="synthetic-model",
        )
        async with ChatCompletionsProvider(
            settings, transport=httpx.MockTransport(handle)
        ) as provider:
            outcome = await run_intake(intake_input(), provider=provider)
        assert outcome.status == (IntakeStatus.FAILED if invalid_output else IntakeStatus.CANDIDATE)
        assert outcome.provider_failure == (
            ProviderFailureCode.OUTPUT_INVALID if invalid_output else None
        )
        assert outcome.calls == 2 and outcome.usage.known_input_tokens == 40
        assert outcome.usage.known_output_tokens == 20 and outcome.usage.fully_observed
        assert "must-not-echo" not in repr(outcome)
        assert calls == ["classification_v1", "intent_v1"]

    asyncio.run(run())


def test_an_ambiguous_historical_boundary_in_the_longer_window_requires_clarification() -> None:
    item = IntakeInput.model_validate(
        intake_input().model_dump()
        | {"reference_clock": datetime(2014, 10, 15, tzinfo=UTC), "timezone": "Africa/Cairo"}
    )
    provider = FixtureProvider(
        category=QuestionClass.TREND, intent=proposal(period="last_six_complete_months")
    )
    outcome = asyncio.run(run_intake(item, provider=provider))
    assert outcome.status == IntakeStatus.CLARIFICATION and outcome.candidate is None
    assert outcome.clarification == (ClarificationField.TIMEZONE,)


def test_concurrent_graphs_do_not_share_call_or_usage_budgets() -> None:
    async def run() -> None:
        first, second = await asyncio.gather(
            run_intake(
                intake_input(), provider=FixtureProvider(), budget=IntakeBudget(max_model_calls=1)
            ),
            run_intake(intake_input(), provider=FixtureProvider()),
        )
        assert first.status == IntakeStatus.FAILED and first.calls == 1
        assert first.failure == IntakeFailure.CALL_BUDGET
        assert first.usage.known_input_tokens == 20
        assert second.status == IntakeStatus.CANDIDATE and second.calls == 2
        assert second.usage.known_input_tokens == 40

    asyncio.run(run())


def test_synchronous_binding_finishing_after_the_deadline_cannot_publish_a_candidate(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    entered: list[bool] = []

    def delayed_calendar(
        *, reference_clock: datetime, timezone: str, count: int
    ) -> CompleteMonthWindow:
        entered.append(True)
        calendar = complete_calendar_months(
            reference_clock=reference_clock, timezone=timezone, count=count
        )
        time.sleep(0.35)
        return calendar

    monkeypatch.setattr("ai_engine.intake.workflow.complete_calendar_months", delayed_calendar)
    outcome = asyncio.run(
        run_intake(
            intake_input(),
            provider=FixtureProvider(),
            budget=IntakeBudget(deadline_seconds=0.25),
        )
    )
    assert entered == [True]
    assert outcome.status == IntakeStatus.FAILED and outcome.candidate is None
    assert outcome.failure == IntakeFailure.DEADLINE
    assert outcome.calls == 2 and outcome.usage.fully_observed
