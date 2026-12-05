import asyncio
import json
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy.exc import DBAPIError

from backend.app.models import ModelKeyResolution
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.model_policy import ModelPolicyAction, ModelPolicyUnavailable
from backend.app.security.source_policy import SourceScope, SourceUnavailable
from backend.app.services.metric_intake_context import MetricIntakeContextBuilder
from backend.app.services.source_grants import SourceGrantService
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_metric_model_keys_postgres import metric_keys
from backend.tests.test_model_credentials_postgres import count

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)
CLOCK = datetime(2026, 5, 4, tzinfo=UTC)


def test_context_binds_actual_metric_revision_and_only_consented_payload_without_model_keys() -> (
    None
):
    async def run() -> None:
        async with metric_keys(newer_metric=True) as (
            fixture,
            source,
            catalog,
            _,
            _,
            inputs,
            _,
            _,
            _,
            lease,
            _,
            _,
            _,
            metadata,
        ):
            context = await MetricIntakeContextBuilder(inputs.writes, inputs.reader).build(
                fixture.identity(),
                lease,
                metric_consent_id=metadata.id,
                reference_clock=CLOCK,
                timezone="America/New_York",
            )
            assert context.source_id == source.id
            assert context.catalog_version_id == catalog.id
            assert context.metric_version_id == metadata.metric_version_id
            assert context.metric_consent_id == metadata.id
            assert context.item.metrics[0].revision == 2
            assert context.item.reference_clock == CLOCK
            assert context.item.timezone == "America/New_York"
            assert context.expires_at <= min(metadata.expires_at, lease.expires_at)
            assert json.loads(context.model_payload_json()) == {
                "question": context.item.question,
                "metrics": [context.item.metrics[0].model_dump(mode="json")],
            }
            assert context.item.question not in repr(context)
            assert inputs.unwrapper.calls == 1
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())


@pytest.mark.parametrize("change", ["wrong_consent", "grant", "cancel"])
def test_invalid_binding_never_decrypts_the_protected_question(change) -> None:
    async def run() -> None:
        async with metric_keys() as (
            fixture,
            source,
            _,
            _,
            _,
            inputs,
            _,
            jobs,
            _,
            lease,
            _,
            _,
            _,
            metadata,
        ):
            if change == "grant":
                await SourceGrantService(inputs.writes).change(
                    fixture.identity(),
                    source.id,
                    fixture.memberships[0],
                    SourceScope.CATALOG_READ,
                    enabled=False,
                    expected_revision=1,
                    expected_membership_revision=1,
                    expected_source_revision=source.revision,
                )
            if change == "cancel":
                await jobs.cancel(fixture.identity(), lease.job_id)
            with pytest.raises((ModelPolicyUnavailable, SourceUnavailable, StaleJobLease)):
                await MetricIntakeContextBuilder(inputs.writes, inputs.reader).build(
                    fixture.identity(),
                    lease,
                    metric_consent_id=uuid4() if change == "wrong_consent" else metadata.id,
                    reference_clock=CLOCK,
                    timezone="UTC",
                )
            assert inputs.unwrapper.calls == 0
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())


def test_revocation_after_question_read_prevents_bound_context_release(monkeypatch) -> None:
    async def run() -> None:
        async with metric_keys() as (
            fixture,
            source,
            _,
            _,
            _,
            inputs,
            _,
            _,
            _,
            lease,
            _,
            _,
            _,
            metadata,
        ):
            read = inputs.reader.read

            async def invalidate_after_read(identity, question_id):
                result = await read(identity, question_id)
                await SourceGrantService(inputs.writes).change(
                    fixture.identity(),
                    source.id,
                    fixture.memberships[0],
                    SourceScope.CATALOG_READ,
                    enabled=False,
                    expected_revision=1,
                    expected_membership_revision=1,
                    expected_source_revision=source.revision,
                )
                return result

            monkeypatch.setattr(inputs.reader, "read", invalidate_after_read)
            with pytest.raises((ModelPolicyUnavailable, SourceUnavailable)):
                await MetricIntakeContextBuilder(inputs.writes, inputs.reader).build(
                    fixture.identity(),
                    lease,
                    metric_consent_id=metadata.id,
                    reference_clock=CLOCK,
                    timezone="UTC",
                )
            assert inputs.unwrapper.calls == 1
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())


def test_deferred_metadata_audit_failure_prevents_question_decrypt_and_context_return() -> None:
    async def run() -> None:
        async with metric_keys() as (
            fixture,
            _,
            _,
            _,
            _,
            inputs,
            _,
            _,
            _,
            lease,
            _,
            _,
            _,
            metadata,
        ):
            async with deferred_audit_failure(fixture, ModelPolicyAction.METRIC_RESOLVED):
                with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                    await MetricIntakeContextBuilder(inputs.writes, inputs.reader).build(
                        fixture.identity(),
                        lease,
                        metric_consent_id=metadata.id,
                        reference_clock=CLOCK,
                        timezone="UTC",
                    )
            assert inputs.unwrapper.calls == 0
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())
