from uuid import uuid4

import pytest
from pydantic import SecretStr, ValidationError

from ai_engine.providers.settings import ModelProviderSettings, ProviderKind
from backend.app.security.model_policy import ModelPolicyUnavailable, ProviderProfile


def profile():
    return ProviderProfile(
        provider=ProviderKind.OPENAI,
        model_reference="synthetic-model",
        credential_version_id=uuid4(),
    )


def test_exact_provider_configuration_binding_excludes_secret_material() -> None:
    configured = profile()
    settings = ModelProviderSettings(
        enabled=True,
        provider=ProviderKind.OPENAI,
        model="synthetic-model",
        api_key=SecretStr("synthetic-must-not-echo"),
    )
    configured.require_configuration(settings, configured.credential_version_id)
    assert "synthetic-must-not-echo" not in configured.model_dump_json()
    assert "api_key" not in configured.model_dump()
    assert "synthetic-model" not in repr(configured)


@pytest.mark.parametrize("change", ["disabled", "model", "credential", "provider"])
def test_changed_or_disabled_configuration_cannot_match_a_profile(change: str) -> None:
    configured = profile()
    settings = ModelProviderSettings(
        enabled=change != "disabled",
        provider=ProviderKind.AZURE_OPENAI if change == "provider" else ProviderKind.OPENAI,
        model="different-model" if change == "model" else "synthetic-model",
        azure_resource="synthetic-resource",
        azure_deployment="synthetic-model",
        api_key=SecretStr("synthetic-key"),
    )
    with pytest.raises(ModelPolicyUnavailable):
        configured.require_configuration(
            settings, uuid4() if change == "credential" else configured.credential_version_id
        )


@pytest.mark.parametrize("change", ["resource", "deployment"])
def test_azure_target_is_exactly_bound(change: str) -> None:
    configured = ProviderProfile(
        provider=ProviderKind.AZURE_OPENAI,
        model_reference="synthetic-deployment",
        azure_resource="synthetic-resource",
        azure_api_version="2024-10-21",
        credential_version_id=uuid4(),
    )
    matching = ModelProviderSettings(
        enabled=True,
        provider=ProviderKind.AZURE_OPENAI,
        api_key=SecretStr("synthetic-key"),
        azure_resource="synthetic-resource",
        azure_deployment="synthetic-deployment",
    )
    configured.require_configuration(matching, configured.credential_version_id)
    mismatching = ModelProviderSettings(
        enabled=True,
        provider=ProviderKind.AZURE_OPENAI,
        api_key=SecretStr("synthetic-key"),
        azure_resource="other-resource" if change == "resource" else "synthetic-resource",
        azure_deployment="other-deployment" if change == "deployment" else "synthetic-deployment",
    )
    with pytest.raises(ModelPolicyUnavailable):
        configured.require_configuration(mismatching, configured.credential_version_id)


@pytest.mark.parametrize(
    "data",
    [
        {"azure_resource": "synthetic-resource"},
        {"azure_api_version": "2024-10-21"},
        {"api_key": "must-not-echo"},
        {"model_reference": "must-not-echo\n"},
        {"model_reference": "x" * 129},
        {"version": "must-not-echo"},
    ],
)
def test_invalid_or_secret_profile_configuration_fails_without_echoing(data) -> None:
    with pytest.raises(ValidationError) as error:
        ProviderProfile.model_validate(profile().model_dump() | data)
    assert "must-not-echo" not in str(error.value)


@pytest.mark.parametrize("change", ["missing_resource", "missing_version", "bad_deployment"])
def test_azure_profiles_reject_incomplete_or_incompatible_targets(change: str) -> None:
    with pytest.raises(ValidationError):
        ProviderProfile(
            provider=ProviderKind.AZURE_OPENAI,
            credential_version_id=uuid4(),
            model_reference="invalid:deployment" if change == "bad_deployment" else "synthetic",
            azure_resource=None if change == "missing_resource" else "synthetic-resource",
            azure_api_version=None if change == "missing_version" else "2024-10-21",
        )
