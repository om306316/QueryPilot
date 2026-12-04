import asyncio
import json
from contextvars import Context
from typing import TypeVar

from langgraph.graph import END, START, StateGraph
from langsmith import tracing_context
from pydantic import BaseModel, ConfigDict, Field

from ai_engine.analytics.calendar import CalendarPlanningRejected, complete_calendar_months
from ai_engine.intake.contracts import (
    ClarificationField,
    Classification,
    IntakeBudget,
    IntakeFailure,
    IntakeInput,
    IntakeOutcome,
    IntakeStatus,
    IntentCandidate,
    IntentProposal,
    MetricReference,
    QuestionClass,
    UsageLedger,
)
from ai_engine.intake.prompts import CLASSIFY_V1, EXTRACT_V1
from ai_engine.providers.contracts import (
    ProviderFailure,
    ProviderFailureCode,
    StructuredOutput,
    StructuredProvider,
    StructuredRequest,
    TokenUsage,
)

Output = TypeVar("Output", bound=StructuredOutput)


class _State(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid", hide_input_in_errors=True)

    item: IntakeInput = Field(repr=False)
    budget: IntakeBudget
    calls: int = 0
    usage: UsageLedger = UsageLedger()
    classification: Classification | None = None
    proposal: IntentProposal | None = Field(default=None, repr=False)
    outcome: IntakeOutcome | None = None


def _outcome(
    state: _State,
    status: IntakeStatus,
    *,
    failure: IntakeFailure | None = None,
    provider_failure: ProviderFailureCode | None = None,
    clarification: tuple[ClarificationField, ...] = (),
    candidate: IntentCandidate | None = None,
) -> IntakeOutcome:
    return IntakeOutcome(
        status=status,
        question_class=state.classification.question_class if state.classification else None,
        candidate=candidate,
        clarification=clarification,
        failure=failure,
        provider_failure=provider_failure,
        calls=state.calls,
        usage=state.usage,
    )


def _add_usage(ledger: UsageLedger, usage: TokenUsage | None) -> UsageLedger:
    if usage is None:
        return ledger.model_copy(update={"fully_observed": False})
    if any(
        type(value) is not int or not 0 <= value <= 100_000_000
        for value in (usage.input_tokens, usage.output_tokens)
    ):
        raise ValueError("Provider violated the validated token-usage contract")
    return UsageLedger(
        known_input_tokens=ledger.known_input_tokens + usage.input_tokens,
        known_output_tokens=ledger.known_output_tokens + usage.output_tokens,
        fully_observed=ledger.fully_observed,
    )


def _route(state: _State) -> str:
    return END if state.outcome is not None else "continue"


async def run_intake(
    item: IntakeInput,
    *,
    provider: StructuredProvider,
    budget: IntakeBudget | None = None,
) -> IntakeOutcome:
    """Unpersisted semantic intake only; never returns SQL or execution authority."""
    policy = budget if budget is not None else IntakeBudget()
    loop = asyncio.get_running_loop()
    deadline = loop.time() + policy.deadline_seconds

    def guard(state: _State, *, calling: bool) -> IntakeOutcome | None:
        reported = state.usage.known_input_tokens + state.usage.known_output_tokens
        if loop.time() >= deadline:
            failure = IntakeFailure.DEADLINE
        elif reported > state.budget.max_reported_tokens or (
            calling and reported == state.budget.max_reported_tokens
        ):
            failure = IntakeFailure.TOKEN_BUDGET
        elif calling and state.calls >= state.budget.max_model_calls:
            failure = IntakeFailure.CALL_BUDGET
        else:
            return None
        return _outcome(state, IntakeStatus.FAILED, failure=failure)

    async def call(
        state: _State, request: StructuredRequest[Output]
    ) -> tuple[_State, Output | None]:
        stopped = guard(state, calling=True)
        if stopped is not None:
            return state.model_copy(update={"outcome": stopped}), None
        called = state.model_copy(update={"calls": state.calls + 1})
        try:
            async with asyncio.timeout_at(deadline):
                reply = await provider.generate(request)
        except TimeoutError:
            failed = called.model_copy(update={"usage": _add_usage(state.usage, None)})
            return failed.model_copy(
                update={
                    "outcome": _outcome(failed, IntakeStatus.FAILED, failure=IntakeFailure.DEADLINE)
                }
            ), None
        except ProviderFailure as error:
            failed = called.model_copy(update={"usage": _add_usage(state.usage, error.usage)})
            return failed.model_copy(
                update={
                    "outcome": _outcome(
                        failed,
                        IntakeStatus.FAILED,
                        failure=IntakeFailure.PROVIDER,
                        provider_failure=error.code,
                    )
                }
            ), None
        called = called.model_copy(update={"usage": _add_usage(state.usage, reply.usage)})
        stopped = guard(called, calling=False)
        if stopped is not None:
            return called.model_copy(update={"outcome": stopped}), None
        return called, reply.value

    async def classify(state: _State) -> dict[str, object]:
        updated, classification = await call(
            state,
            StructuredRequest(
                "classification_v1",
                Classification,
                CLASSIFY_V1,
                json.dumps({"question": state.item.question}, ensure_ascii=False),
                128,
            ),
        )
        if classification is None:
            return {"calls": updated.calls, "usage": updated.usage, "outcome": updated.outcome}
        updated = updated.model_copy(update={"classification": classification})
        category = classification.question_class
        outcome = (
            _outcome(updated, IntakeStatus.REJECTED)
            if category == QuestionClass.MUTATION
            else _outcome(updated, IntakeStatus.UNSUPPORTED)
            if category == QuestionClass.FORECAST
            else _outcome(
                updated, IntakeStatus.CLARIFICATION, clarification=(ClarificationField.QUESTION,)
            )
            if category == QuestionClass.UNKNOWN
            else None
        )
        return {
            "calls": updated.calls,
            "usage": updated.usage,
            "classification": classification,
            "outcome": outcome,
        }

    async def extract(state: _State) -> dict[str, object]:
        updated, proposal = await call(
            state,
            StructuredRequest(
                "intent_v1", IntentProposal, EXTRACT_V1, state.item.context_json(), 768
            ),
        )
        return {
            "calls": updated.calls,
            "usage": updated.usage,
            "proposal": proposal,
            "outcome": updated.outcome,
        }

    def bind(state: _State) -> dict[str, object]:
        stopped = guard(state, calling=False)
        if stopped is not None:
            return {"outcome": stopped}
        proposal, classification = state.proposal, state.classification
        if proposal is None or classification is None:
            raise RuntimeError("Intake graph reached binding without a typed proposal")
        missing = set(proposal.unresolved)
        definitions = {metric.id: metric for metric in state.item.metrics}
        if (
            not proposal.metric_ids
            or len(set(proposal.metric_ids)) != len(proposal.metric_ids)
            or any(metric not in definitions for metric in proposal.metric_ids)
        ):
            missing.add(ClarificationField.METRIC)
        selected = tuple(
            definitions[metric] for metric in proposal.metric_ids if metric in definitions
        )
        if proposal.currency is None or any(
            metric.currency != proposal.currency for metric in selected
        ):
            missing.add(ClarificationField.CURRENCY)
        if len(set(proposal.dimensions)) != len(proposal.dimensions) or any(
            dimension not in metric.dimensions
            for metric in selected
            for dimension in proposal.dimensions
        ):
            missing.add(ClarificationField.DIMENSION)
        if proposal.requires_filter:
            missing.add(ClarificationField.FILTER)
        if proposal.period == "unresolved":
            missing.add(ClarificationField.PERIOD)
        if classification.question_class in (QuestionClass.COMPARISON, QuestionClass.ANOMALY) and (
            proposal.period != "last_two_complete_months"
        ):
            missing.add(ClarificationField.COMPARISON)
        if missing:
            return {
                "outcome": _outcome(
                    state,
                    IntakeStatus.CLARIFICATION,
                    clarification=tuple(sorted(missing)),
                )
            }
        counts = {
            "last_complete_month": 1,
            "last_two_complete_months": 2,
            "last_six_complete_months": 6,
        }
        try:
            calendar = complete_calendar_months(
                reference_clock=state.item.reference_clock,
                timezone=state.item.timezone,
                count=counts[proposal.period],
            )
        except CalendarPlanningRejected:
            return {
                "outcome": _outcome(
                    state,
                    IntakeStatus.CLARIFICATION,
                    clarification=(ClarificationField.TIMEZONE,),
                )
            }
        if proposal.currency is None:
            raise RuntimeError("Intake currency invariant failed")
        candidate = IntentCandidate(
            metrics=tuple(
                MetricReference(id=metric.id, revision=metric.revision) for metric in selected
            ),
            dimensions=tuple(proposal.dimensions),
            currency=proposal.currency,
            calendar=calendar,
        )
        return {"outcome": _outcome(state, IntakeStatus.CANDIDATE, candidate=candidate)}

    graph = (
        StateGraph(_State)
        .add_node("classify", classify)
        .add_node("extract", extract)
        .add_node("bind", bind)
        .add_edge(START, "classify")
        .add_conditional_edges("classify", _route, {END: END, "continue": "extract"})
        .add_conditional_edges("extract", _route, {END: END, "continue": "bind"})
        .add_edge("bind", END)
        .compile()
    )

    async def invoke() -> IntakeOutcome:
        with tracing_context(enabled=False, parent=False, inherit_parent_tags_and_metadata=False):
            final = await graph.ainvoke(
                _State(item=item, budget=policy),
                config={"callbacks": [], "recursion_limit": 8},
            )
        outcome = final.get("outcome")
        if not isinstance(outcome, IntakeOutcome):
            raise RuntimeError("Intake graph did not produce a typed outcome")
        if outcome.status != IntakeStatus.FAILED and loop.time() >= deadline:
            return _outcome(
                _State.model_validate(final),
                IntakeStatus.FAILED,
                failure=IntakeFailure.DEADLINE,
            )
        return outcome

    return await asyncio.create_task(invoke(), context=Context())
