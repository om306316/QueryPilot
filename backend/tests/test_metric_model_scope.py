import asyncio
from unittest.mock import Mock
from uuid import uuid4

import pytest

from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import VerifiedIdentity
from backend.app.security.model_credentials import ModelKeyDecryptor
from backend.app.security.model_policy import ModelPolicyUnavailable
from backend.app.services.model_credentials import ModelKeyResolver
from backend.app.services.model_effects import ModelEffectLedger


@pytest.mark.parametrize("invalid", [None, "not-a-consent-id"])
def test_explicit_metric_issue_cannot_fall_back_to_question_scope(invalid) -> None:
    sessions = Mock()
    with pytest.raises(ModelPolicyUnavailable):
        asyncio.run(
            ModelEffectLedger(sessions).mark_metric_issued(
                VerifiedIdentity(uuid4(), uuid4()),
                Mock(spec=JobLease),
                uuid4(),
                uuid4(),
                invalid,
                Mock(),
                uuid4(),
            )
        )
    sessions.begin.assert_not_called()


@pytest.mark.parametrize("invalid", [None, "not-a-consent-id"])
def test_explicit_metric_key_resolution_cannot_fall_back_to_question_scope(invalid) -> None:
    sessions, decryptor = Mock(), Mock(spec=ModelKeyDecryptor)
    with pytest.raises(ModelPolicyUnavailable):
        asyncio.run(
            ModelKeyResolver(sessions, decryptor).resolve_metric(
                VerifiedIdentity(uuid4(), uuid4()),
                Mock(spec=JobLease),
                uuid4(),
                invalid,
            )
        )
    sessions.begin.assert_not_called()
    decryptor.decrypt.assert_not_called()
