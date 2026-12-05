import asyncio
import json
from datetime import UTC, datetime
from unittest.mock import Mock
from uuid import uuid4

import pytest

from ai_engine.intake.contracts import IntakeInput
from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import VerifiedIdentity
from backend.app.security.model_policy import ModelPolicyUnavailable
from backend.app.security.semantic_metrics import CountFormula
from backend.app.services.metric_intake_context import (
    MetricIntakeContext,
    MetricIntakeContextBuilder,
    MetricIntakeUnsupported,
    monetary_vocabulary,
)
from backend.tests.test_semantic_metrics import definition


def test_monetary_vocabulary_uses_exact_approved_names_currency_and_version() -> None:
    metric = monetary_vocabulary(definition(), 7)
    assert metric.id == definition().key
    assert metric.revision == 7
    assert metric.currency == "USD"
    assert metric.dimensions == tuple(item.name for item in definition().dimensions)


def test_nonmonetary_metric_cannot_acquire_an_invented_currency() -> None:
    with pytest.raises(MetricIntakeUnsupported):
        monetary_vocabulary(
            definition().model_copy(update={"formula": CountFormula(operator="count_rows")}),
            1,
        )


def test_model_payload_has_only_the_owned_question_and_one_metric_not_clock_or_source() -> None:
    instant = datetime(2026, 5, 4, tzinfo=UTC)
    item = IntakeInput(
        question="synthetic private question",
        metrics=(monetary_vocabulary(definition(), 3),),
        reference_clock=instant,
        timezone="America/New_York",
    )
    context = MetricIntakeContext(
        uuid4(),
        uuid4(),
        uuid4(),
        uuid4(),
        "a" * 64,
        instant,
        item,
    )
    payload = json.loads(context.model_payload_json())
    assert payload == {
        "question": item.question,
        "metrics": [item.metrics[0].model_dump(mode="json")],
    }
    assert "synthetic private question" not in repr(context)
    assert context.status == "requires_current_dispatch_gates"


@pytest.mark.parametrize("invalid", [None, "not-a-consent-id"])
def test_invalid_explicit_consent_never_decrypts_a_question_or_opens_a_session(invalid) -> None:
    sessions, questions = Mock(), Mock()
    with pytest.raises(ModelPolicyUnavailable):
        asyncio.run(
            MetricIntakeContextBuilder(sessions, questions).build(
                VerifiedIdentity(uuid4(), uuid4()),
                Mock(spec=JobLease),
                metric_consent_id=invalid,
                reference_clock=datetime(2026, 5, 4, tzinfo=UTC),
                timezone="UTC",
            )
        )
    sessions.begin.assert_not_called()
    questions.read.assert_not_called()
