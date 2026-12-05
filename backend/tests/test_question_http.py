import base64

import pytest
from pydantic import ValidationError

from backend.tests.test_foundation import Readiness, client_for, settings


@pytest.mark.parametrize(
    "changes",
    [
        {"question_submission_enabled": True},
        {
            "question_submission_enabled": True,
            "question_wrapping_key": base64.b64encode(b"x" * 32).decode(),
        },
        {"question_wrapping_key": "not base64"},
        {"question_wrapping_key": base64.b64encode(b"x" * 16).decode()},
        {
            "question_submission_enabled": True,
            "local_auth_enabled": True,
            "auth_origin": "https://test",
            "question_wrapping_key": base64.b64encode(b"x" * 32).decode(),
            "environment": "production",
        },
    ],
)
def test_question_submission_configuration_requires_safe_explicit_activation(changes) -> None:
    with pytest.raises(ValidationError):
        settings(**changes)


@pytest.mark.anyio
async def test_default_off_question_http_never_claims_analytical_execution() -> None:
    async with client_for(settings(), Readiness(True)) as client:
        result = await client.post("/api/v1/questions", json={"question": "must-not-echo"})
        assert result.status_code == 404 and "must-not-echo" not in result.text
        platform = (await client.get("/api/v1/platform")).json()["data"]
        assert platform["question_submission_available"] is False
        assert platform["analytics_available"] is False
