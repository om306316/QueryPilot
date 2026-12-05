import asyncio
from dataclasses import replace
from uuid import uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.providers.settings import ModelProviderSettings, ProviderKind
from backend.app.models import ModelIssuedEffect
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobPolicy, StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.model_attempts import ModelObservation
from backend.app.security.model_effects import (
    ModelEffectAction,
    ModelEffectConflict,
    ModelEffectReceipt,
)
from backend.app.security.model_policy import ModelPolicyUnavailable
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services import model_effects as effect_module
from backend.app.services.model_attempts import ModelAttemptLedger
from backend.app.services.model_effects import ModelEffectLedger
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_analysis_jobs_postgres import control, wait_until
from backend.tests.test_analysis_questions_postgres import questions
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_model_attempts_postgres import SPEC
from backend.tests.test_model_policy_postgres import policy

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


async def effects(fixture, services, job_policy=None):
    policies, parent, profile, configuration, admin = await policy(fixture, services)
    jobs = await control(fixture, services, job_policy)
    await jobs.enqueue(fixture.identity(), parent.id)
    lease = await jobs.claim(fixture.identity(), parent.id)
    consent = await policies.consent(fixture.identity(), parent.id, profile.id)
    async with async_sessionmaker(fixture.engine).begin() as session:
        await session.execute(
            text(
                "GRANT SELECT, INSERT ON model_attempts, model_attempt_observations, "
                f"model_issued_effects TO {fixture.quoted_role}"
            )
        )
    accounting = ModelAttemptLedger(services.writes)
    attempt = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
    settings = ModelProviderSettings(
        enabled=True,
        provider=ProviderKind.OPENAI,
        model="synthetic-model",
        api_key=SecretStr("synthetic-key"),
    )
    return (
        ModelEffectLedger(services.writes),
        accounting,
        jobs,
        policies,
        profile,
        configuration,
        admin,
        lease,
        consent,
        attempt,
        settings,
    )


async def count(fixture):
    async with async_sessionmaker(fixture.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(ModelIssuedEffect)
            .where(ModelIssuedEffect.organization_id == fixture.organizations[0])
        )


def test_committed_marker_cannot_be_reissued_and_remains_unknown_until_accounted() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            (
                journal,
                accounting,
                _,
                _,
                _,
                configuration,
                _,
                lease,
                consent,
                attempt,
                settings,
            ) = await effects(fixture, services)
            receipt = await journal.mark_issued(
                fixture.identity(),
                lease,
                attempt.id,
                consent.id,
                settings,
                configuration.credential_version_id,
            )
            assert receipt.id == attempt.id and receipt.dispatch_deadline_at <= lease.expires_at
            assert not (await accounting.usage(fixture.identity(), lease.job_id)).fully_observed
            with pytest.raises(ModelEffectConflict):
                await journal.mark_issued(
                    fixture.identity(),
                    lease,
                    attempt.id,
                    consent.id,
                    settings,
                    configuration.credential_version_id,
                )
            await accounting.observe(
                fixture.identity(),
                lease,
                attempt.id,
                ModelObservation(outcome="cancelled", input_tokens=0, output_tokens=0),
            )
            assert await count(fixture) == 1 and services.unwrapper.calls == 0

    asyncio.run(run())


@pytest.mark.parametrize(
    "change",
    [
        "consent",
        "credential",
        "settings",
        "lease",
        "cancel",
        "revoked",
        "foreign",
    ],
)
def test_issued_marker_requires_exact_live_authority_and_configuration(change) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            (
                journal,
                _,
                jobs,
                policies,
                profile,
                configuration,
                admin,
                lease,
                consent,
                attempt,
                settings,
            ) = await effects(fixture, services)
            if change == "cancel":
                await jobs.cancel(fixture.identity(), lease.job_id)
            if change == "revoked":
                await policies.revoke(admin, profile.id)
            if change == "settings":
                settings = ModelProviderSettings(
                    enabled=True,
                    provider=ProviderKind.OPENAI,
                    model="different-model",
                    api_key=SecretStr("synthetic-key"),
                )
            with pytest.raises((ModelPolicyUnavailable, StaleJobLease, AccessDenied)):
                await journal.mark_issued(
                    fixture.identity(1) if change == "foreign" else fixture.identity(),
                    replace(lease, token=uuid4()) if change == "lease" else lease,
                    attempt.id,
                    uuid4() if change == "consent" else consent.id,
                    settings,
                    uuid4() if change == "credential" else configuration.credential_version_id,
                )
            assert await count(fixture) == 0

    asyncio.run(run())


@pytest.mark.parametrize("known", [True, False])
def test_an_already_observed_reservation_cannot_be_issued(known: bool) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            (
                journal,
                accounting,
                _,
                _,
                _,
                configuration,
                _,
                lease,
                consent,
                attempt,
                settings,
            ) = await effects(fixture, services)
            await accounting.observe(
                fixture.identity(),
                lease,
                attempt.id,
                ModelObservation(
                    outcome="cancelled",
                    input_tokens=0 if known else None,
                    output_tokens=0 if known else None,
                ),
            )
            with pytest.raises(ModelEffectConflict):
                await journal.mark_issued(
                    fixture.identity(),
                    lease,
                    attempt.id,
                    consent.id,
                    settings,
                    configuration.credential_version_id,
                )
            assert await count(fixture) == 0

    asyncio.run(run())


def test_concurrent_issue_has_one_winner_not_two_dispatch_receipts() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            (
                journal,
                _,
                _,
                _,
                _,
                configuration,
                _,
                lease,
                consent,
                attempt,
                settings,
            ) = await effects(fixture, services)
            results = await asyncio.gather(
                *[
                    journal.mark_issued(
                        fixture.identity(),
                        lease,
                        attempt.id,
                        consent.id,
                        settings,
                        configuration.credential_version_id,
                    )
                    for _ in range(2)
                ],
                return_exceptions=True,
            )
            assert sum(isinstance(result, ModelEffectReceipt) for result in results) == 1
            assert sum(isinstance(result, ModelEffectConflict) for result in results) == 1
            assert await count(fixture) == 1

    asyncio.run(run())


def test_database_checks_real_expiry_after_a_stale_application_clock(monkeypatch) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            (
                journal,
                _,
                _,
                _,
                _,
                configuration,
                _,
                lease,
                consent,
                attempt,
                settings,
            ) = await effects(fixture, services, JobPolicy(job_seconds=5, lease_seconds=2))
            clock = effect_module.database_clock

            async def delayed_clock(session):
                now = await clock(session)
                await wait_until(fixture, lease.expires_at)
                return now

            monkeypatch.setattr(effect_module, "database_clock", delayed_clock)
            with pytest.raises(DBAPIError, match="requires a live running lease"):
                await journal.mark_issued(
                    fixture.identity(),
                    lease,
                    attempt.id,
                    consent.id,
                    settings,
                    configuration.credential_version_id,
                )
            assert await count(fixture) == 0

    asyncio.run(run())


def test_deferred_audit_failure_prevents_issued_receipt() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            (
                journal,
                _,
                _,
                _,
                _,
                configuration,
                _,
                lease,
                consent,
                attempt,
                settings,
            ) = await effects(fixture, services)
            async with deferred_audit_failure(fixture, ModelEffectAction.ISSUED):
                with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                    await journal.mark_issued(
                        fixture.identity(),
                        lease,
                        attempt.id,
                        consent.id,
                        settings,
                        configuration.credential_version_id,
                    )
            assert await count(fixture) == 0

    asyncio.run(run())


def test_cancellation_after_audit_flush_rolls_back_issued_marker(monkeypatch) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            (
                journal,
                _,
                _,
                _,
                _,
                configuration,
                _,
                lease,
                consent,
                attempt,
                settings,
            ) = await effects(fixture, services)
            record = AuditRepository.record

            async def cancelled_record(repository, *args, **kwargs):
                await record(repository, *args, **kwargs)
                raise asyncio.CancelledError()

            monkeypatch.setattr(AuditRepository, "record", cancelled_record)
            with pytest.raises(asyncio.CancelledError):
                await journal.mark_issued(
                    fixture.identity(),
                    lease,
                    attempt.id,
                    consent.id,
                    settings,
                    configuration.credential_version_id,
                )
            assert await count(fixture) == 0

    asyncio.run(run())


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE model_issued_effects SET id = id",
        "DELETE FROM model_issued_effects",
        "TRUNCATE model_issued_effects, model_key_resolutions",
    ],
)
def test_issued_markers_are_immutable_even_with_write_privileges(statement) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            (
                journal,
                _,
                _,
                _,
                _,
                configuration,
                _,
                lease,
                consent,
                attempt,
                settings,
            ) = await effects(fixture, services)
            await journal.mark_issued(
                fixture.identity(),
                lease,
                attempt.id,
                consent.id,
                settings,
                configuration.credential_version_id,
            )
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE, DELETE, TRUNCATE ON model_issued_effects "
                        f"TO {fixture.quoted_role}"
                    )
                )
                await session.execute(
                    text(f"GRANT TRUNCATE ON model_key_resolutions TO {fixture.quoted_role}")
                )
            with pytest.raises(DBAPIError, match="model issued markers are immutable"):
                async with services.writes.begin() as session:
                    await set_tenant_context(session, fixture.organizations[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                        {"owner": str(fixture.memberships[0])},
                    )
                    await session.execute(text(statement))
            assert await count(fixture) == 1

    asyncio.run(run())


def test_issued_marker_owner_rls_is_forced_and_pool_context_resets() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            (
                journal,
                _,
                _,
                _,
                _,
                configuration,
                _,
                lease,
                consent,
                attempt,
                settings,
            ) = await effects(fixture, services)
            await journal.mark_issued(
                fixture.identity(),
                lease,
                attempt.id,
                consent.id,
                settings,
                configuration.credential_version_id,
            )
            for organization, owner, expected in (
                (None, None, 0),
                (fixture.organizations[0], None, 0),
                (fixture.organizations[0], fixture.memberships[1], 0),
                (fixture.organizations[1], fixture.memberships[0], 0),
                (fixture.organizations[0], fixture.memberships[0], 1),
                (None, None, 0),
            ):
                async with services.writes.begin() as session:
                    assert await session.scalar(
                        text(
                            "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class "
                            "WHERE oid = 'model_issued_effects'::regclass"
                        )
                    )
                    if organization is not None:
                        await set_tenant_context(session, organization)
                    if owner is not None:
                        await session.execute(
                            text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                            {"owner": str(owner)},
                        )
                    assert (
                        await session.scalar(select(func.count()).select_from(ModelIssuedEffect))
                        == expected
                    )

    asyncio.run(run())
