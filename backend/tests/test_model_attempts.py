import pytest
from pydantic import ValidationError

from ai_engine.providers.contracts import ProviderFailureCode
from ai_engine.providers.settings import ProviderKind
from backend.app.security.model_attempts import ModelAttemptSpec, ModelObservation


@pytest.mark.parametrize(
    "values",
    [
        {"outcome": "succeeded"},
        {"outcome": "succeeded", "input_tokens": 1},
        {"outcome": "failed"},
        {"outcome": "failed", "failure_code": ProviderFailureCode.TIMEOUT, "input_tokens": 1},
        {"outcome": "cancelled", "failure_code": ProviderFailureCode.TIMEOUT},
        {"outcome": "succeeded", "input_tokens": True, "output_tokens": 1},
        {"outcome": "succeeded", "input_tokens": -1, "output_tokens": 1},
        {"outcome": "succeeded", "input_tokens": 100_000_001, "output_tokens": 1},
        {"outcome": "succeeded", "input_tokens": 1.5, "output_tokens": 1},
    ],
)
def test_incoherent_partial_or_coercible_usage_is_not_manufactured_as_known(values: dict) -> None:
    with pytest.raises(ValidationError):
        ModelObservation(**values)


@pytest.mark.parametrize("reference", ["", "https://must-not-echo.invalid", "x\nsecret", "x" * 129])
def test_model_reference_is_a_bounded_configured_identifier_not_freeform_text(
    reference: str,
) -> None:
    with pytest.raises(ValidationError) as error:
        ModelAttemptSpec(
            provider=ProviderKind.OPENAI,
            model_reference=reference,
            requested_output_tokens=128,
        )
    assert "must-not-echo" not in str(error.value)


def test_explicit_unknown_cancellation_is_distinct_from_observed_zero() -> None:
    unknown = ModelObservation(outcome="cancelled")
    known_zero = ModelObservation(outcome="cancelled", input_tokens=0, output_tokens=0)
    assert unknown != known_zero and unknown.input_tokens is None
