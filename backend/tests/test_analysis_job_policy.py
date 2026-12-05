import pytest
from pydantic import ValidationError

from backend.app.security.analysis_jobs import JobPolicy


@pytest.mark.parametrize(
    "values",
    [
        {"job_seconds": 301},
        {"lease_seconds": 61},
        {"job_seconds": 5, "lease_seconds": 6},
        {"job_seconds": 0, "lease_seconds": 0},
        {"lease_seconds": True},
        {"lease_seconds": 1.5},
        {"max_model_calls": 3},
        {"max_model_calls": 0},
        {"max_reported_tokens": 0},
        {"max_reported_tokens": 32769},
    ],
)
def test_job_policy_rejects_unbounded_incoherent_or_coercible_deadlines(values: dict) -> None:
    with pytest.raises(ValidationError):
        JobPolicy(**values)
