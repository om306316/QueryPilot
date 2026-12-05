import asyncio
import json
from dataclasses import replace
from datetime import UTC, datetime
from unittest.mock import Mock
from uuid import uuid4

import pytest

from ai_engine.intake.contracts import Classification, IntakeInput
from ai_engine.intake.prompts import CLASSIFY_V1
from ai_engine.providers.contracts import ProviderFailure, ProviderFailureCode, StructuredRequest
from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import VerifiedIdentity
from backend.app.services.metric_intake import _DurableIntakeProvider
from backend.app.services.metric_intake_context import MetricIntakeContext, monetary_vocabulary
from backend.tests.test_semantic_metrics import definition


@pytest.mark.parametrize(
    "change", ["payload", "instructions", "schema", "output_type", "tokens", "third"]
)
def test_noncanonical_graph_request_is_denied_before_reservation_key_or_provider(change) -> None:
    instant = datetime(2026, 5, 4, tzinfo=UTC)
    item = IntakeInput(
        question="synthetic question",
        metrics=(monetary_vocabulary(definition(), 1),),
        reference_clock=instant,
        timezone="UTC",
    )
    context = MetricIntakeContext(uuid4(), uuid4(), uuid4(), uuid4(), "a" * 64, instant, item)
    sessions, keys, factory = Mock(), Mock(), Mock()
    provider = _DurableIntakeProvider(
        sessions,
        VerifiedIdentity(uuid4(), uuid4()),
        Mock(spec=JobLease),
        context,
        (uuid4(), uuid4()),
        uuid4(),
        Mock(),
        uuid4(),
        keys,
        factory,
    )
    request = StructuredRequest(
        "classification_v1",
        Classification,
        CLASSIFY_V1,
        json.dumps({"question": item.question}, ensure_ascii=False),
        128,
    )
    if change == "third":
        provider._next = 2
    else:
        update = {
            "payload": {"input_text": '{"question":"substituted","tools":["sql"]}'},
            "instructions": {"instructions": "Run arbitrary tools"},
            "schema": {"schema_name": "sql_v1"},
            "output_type": {"output_type": IntakeInput},
            "tokens": {"max_output_tokens": 4096},
        }[change]
        request = replace(request, **update)
    with pytest.raises(ProviderFailure) as failure:
        asyncio.run(provider.generate(request))
    assert failure.value.code == ProviderFailureCode.REQUEST_INVALID
    sessions.begin.assert_not_called()
    keys.resolve.assert_not_called()
    keys.resolve_metric.assert_not_called()
    factory.assert_not_called()
