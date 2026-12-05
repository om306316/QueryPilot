import asyncio
from dataclasses import replace
from uuid import uuid4

import pytest
from pydantic import SecretStr
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.providers.settings import ModelProviderSettings, ProviderKind
from backend.app.connectors.credentials import CredentialDecryptor, CredentialEncryptor
from backend.app.models import Membership, ModelCredential, ModelKeyResolution, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobPolicy, StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.model_attempts import ModelObservation
from backend.app.security.model_credentials import (
    ModelCredentialAction,
    ModelCredentialProtectionError,
    ModelKeyAlreadyResolved,
    ModelKeyDecryptor,
    ModelKeyEncryptor,
)
from backend.app.security.model_policy import ModelPolicyUnavailable
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services import model_credentials as credential_module
from backend.app.services.model_attempts import ModelAttemptLedger
from backend.app.services.model_credentials import ModelKeyResolver, ModelKeyWriter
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


async def keys(fixture, services, *, issued=True, job_policy=None, wrong_model=False):
    policies, parent, _, _, admin = await policy(fixture, services)
    jobs = await control(fixture, services, job_policy)
    await jobs.enqueue(fixture.identity(), parent.id)
    lease = await jobs.claim(fixture.identity(), parent.id)
    async with services.reads.begin() as session:
        reader_role = await session.scalar(text("SELECT current_user"))
    quoted_reader = fixture.engine.dialect.identifier_preparer.quote(reader_role)
    async with async_sessionmaker(fixture.engine).begin() as session:
        await session.execute(
            text(
                "GRANT SELECT, INSERT ON model_attempts, model_attempt_observations, "
                f"model_issued_effects TO {fixture.quoted_role}"
            )
        )
        await session.execute(text(f"GRANT INSERT ON model_credentials TO {fixture.quoted_role}"))
        await session.execute(
            text(
                "GRANT SELECT (id, organization_id, creator_membership_id, slot, "
                "user_revision, membership_revision, created_at, expires_at) "
                f"ON model_credentials TO {fixture.quoted_role}"
            )
        )
        await session.execute(
            text(
                "GRANT SELECT ON analysis_requests, analysis_jobs, model_profiles, "
                "model_profile_revocations, model_question_consents, model_attempts, "
                "model_attempt_observations, model_issued_effects, model_credentials "
                f"TO {quoted_reader}"
            )
        )
        await session.execute(
            text(f"GRANT SELECT, INSERT ON model_key_resolutions TO {quoted_reader}")
        )
        await session.execute(text(f"GRANT UPDATE ON analysis_jobs TO {quoted_reader}"))
        await session.execute(
            text(f"GRANT SELECT ON model_key_resolutions TO {fixture.quoted_role}")
        )
    settings = ModelProviderSettings(
        enabled=True,
        provider=ProviderKind.OPENAI,
        model="synthetic-model",
        api_key=SecretStr("synthetic-model-key-must-not-echo"),
    )
    writer = ModelKeyWriter(
        services.writes, ModelKeyEncryptor(CredentialEncryptor(services.unwrapper.keys))
    )
    receipt = await writer.register(admin, settings)
    descriptor = receipt.profile
    if wrong_model:
        descriptor = descriptor.model_copy(update={"model_reference": "different-model"})
    registered = await policies.register(fixture.identity(), descriptor)
    consent = await policies.consent(fixture.identity(), parent.id, registered.id)
    accounting = ModelAttemptLedger(services.writes)
    spec = SPEC.model_copy(update={"model_reference": descriptor.model_reference})
    attempt = await accounting.reserve(fixture.identity(), lease, uuid4(), spec)
    if issued:
        matching = ModelProviderSettings(
            enabled=True,
            provider=ProviderKind.OPENAI,
            model=descriptor.model_reference,
            api_key=settings.api_key,
        )
        await ModelEffectLedger(services.writes).mark_issued(
            fixture.identity(),
            lease,
            attempt.id,
            consent.id,
            matching,
            descriptor.credential_version_id,
        )
    resolver = ModelKeyResolver(
        services.reads, ModelKeyDecryptor(CredentialDecryptor(services.unwrapper))
    )
    return writer, resolver, jobs, policies, accounting, admin, lease, attempt, receipt, settings


async def count(fixture, model):
    async with async_sessionmaker(fixture.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(model)
            .where(model.organization_id == fixture.organizations[0])
        )


def test_key_resolution_returns_only_sealed_exact_version_once_after_committed_audit() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, resolver, _, _, _, _, lease, attempt, receipt, settings = await keys(
                fixture, services
            )
            resolved = await resolver.resolve(fixture.identity(), lease, attempt.id)
            assert resolved.settings.api_key == settings.api_key
            assert resolved.credential_version_id == receipt.profile.credential_version_id
            assert resolved.expires_at <= lease.expires_at
            assert "must-not-echo" not in repr(resolved)
            with pytest.raises(ModelKeyAlreadyResolved):
                await resolver.resolve(fixture.identity(), lease, attempt.id)
            assert services.unwrapper.calls == 1
            assert await count(fixture, ModelKeyResolution) == 1
            with pytest.raises(DBAPIError, match="permission denied"):
                async with services.writes.begin() as session:
                    await session.execute(text("SELECT ciphertext FROM model_credentials"))
            async with async_sessionmaker(fixture.engine).begin() as session:
                stored = await session.get(ModelCredential, resolved.credential_version_id)
                assert stored is not None and b"must-not-echo" not in stored.ciphertext

    asyncio.run(run())


@pytest.mark.parametrize("change", ["unissued", "lease", "foreign", "cancel", "observed"])
def test_no_key_unwrap_occurs_without_current_unobserved_issued_authority(change) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, resolver, jobs, _, accounting, _, lease, attempt, _, _ = await keys(
                fixture, services, issued=change != "unissued"
            )
            if change == "cancel":
                await jobs.cancel(fixture.identity(), lease.job_id)
            if change == "observed":
                await accounting.observe(
                    fixture.identity(), lease, attempt.id, ModelObservation(outcome="cancelled")
                )
            with pytest.raises((ModelPolicyUnavailable, StaleJobLease, AccessDenied)):
                await resolver.resolve(
                    fixture.identity(1) if change == "foreign" else fixture.identity(),
                    replace(lease, token=uuid4()) if change == "lease" else lease,
                    attempt.id,
                )
            assert services.unwrapper.calls == 0
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())


@pytest.mark.parametrize("change", ["user_revision", "member_revision", "disabled", "role"])
def test_stale_key_registrar_is_rejected_even_with_fresh_policy_and_request(change) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, resolver, _, _, _, admin, lease, attempt, _, _ = await keys(fixture, services)
            async with async_sessionmaker(fixture.engine).begin() as session:
                if change == "user_revision":
                    await session.execute(
                        update(User)
                        .where(User.id == admin.user_id)
                        .values(auth_revision=User.auth_revision + 1)
                    )
                else:
                    values = {
                        "member_revision": {"revision": Membership.revision + 1},
                        "disabled": {"enabled": False},
                        "role": {"role": "ANALYST"},
                    }[change]
                    await session.execute(
                        update(Membership)
                        .where(
                            Membership.user_id == admin.user_id,
                            Membership.organization_id == fixture.organizations[0],
                        )
                        .values(**values)
                    )
            with pytest.raises(ModelPolicyUnavailable):
                await resolver.resolve(fixture.identity(), lease, attempt.id)
            assert services.unwrapper.calls == 0

    asyncio.run(run())


def test_profile_metadata_cannot_substitute_a_different_target_for_the_sealed_key() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, resolver, _, _, _, _, lease, attempt, _, _ = await keys(
                fixture, services, wrong_model=True
            )
            with pytest.raises(ModelCredentialProtectionError):
                await resolver.resolve(fixture.identity(), lease, attempt.id)
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())


def test_key_expiry_is_rechecked_after_decryption_before_any_secret_return(monkeypatch) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, resolver, _, _, _, _, lease, attempt, _, _ = await keys(
                fixture, services, job_policy=JobPolicy(job_seconds=5, lease_seconds=2)
            )
            decrypt = resolver._decryptor.decrypt

            async def delayed_decrypt(envelope, context):
                restored = await decrypt(envelope, context)
                await wait_until(fixture, lease.expires_at)
                return restored

            monkeypatch.setattr(resolver._decryptor, "decrypt", delayed_decrypt)
            with pytest.raises(ModelPolicyUnavailable):
                await resolver.resolve(fixture.identity(), lease, attempt.id)
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())


@pytest.mark.parametrize(
    "action",
    [
        ModelCredentialAction.REGISTERED,
        ModelCredentialAction.RESOLVED,
    ],
)
def test_deferred_key_audit_failure_rolls_back_and_prevents_secret_receipts(action) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            writer, resolver, _, _, _, admin, lease, attempt, _, settings = await keys(
                fixture, services
            )
            async with deferred_audit_failure(fixture, action):
                with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                    if action == ModelCredentialAction.REGISTERED:
                        await writer.register(admin, settings)
                    else:
                        await resolver.resolve(fixture.identity(), lease, attempt.id)
            assert await count(fixture, ModelCredential) == 1
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())


def test_concurrent_key_resolution_has_only_one_secret_receipt() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, resolver, _, _, _, _, lease, attempt, _, _ = await keys(fixture, services)
            results = await asyncio.gather(
                resolver.resolve(fixture.identity(), lease, attempt.id),
                resolver.resolve(fixture.identity(), lease, attempt.id),
                return_exceptions=True,
            )
            assert sum(isinstance(value, ModelKeyAlreadyResolved) for value in results) == 1
            assert sum(not isinstance(value, BaseException) for value in results) == 1
            assert services.unwrapper.calls == 1

    asyncio.run(run())


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE model_credentials SET id = id",
        "DELETE FROM model_credentials",
        "TRUNCATE model_credentials, model_key_resolutions",
        "UPDATE model_key_resolutions SET id = id",
        "DELETE FROM model_key_resolutions",
        "TRUNCATE model_key_resolutions",
    ],
)
def test_keys_and_resolution_journal_are_immutable_even_with_write_privileges(statement):
    async def run():
        async with database() as fixture, questions(fixture) as services:
            _, resolver, _, _, _, _, lease, attempt, _, _ = await keys(fixture, services)
            await resolver.resolve(fixture.identity(), lease, attempt.id)
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE, DELETE, TRUNCATE ON model_credentials, "
                        f"model_key_resolutions TO {fixture.quoted_role}"
                    )
                )
            with pytest.raises(DBAPIError, match="model key records are immutable"):
                async with services.writes.begin() as session:
                    await set_tenant_context(session, fixture.organizations[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                        {"owner": str(fixture.memberships[0])},
                    )
                    await session.execute(text(statement))
            assert await count(fixture, ModelCredential) == 1
            assert await count(fixture, ModelKeyResolution) == 1

    asyncio.run(run())


def test_key_tenant_and_resolution_owner_rls_are_forced_and_context_resets():
    async def run():
        async with database() as fixture, questions(fixture) as services:
            _, resolver, _, _, _, _, lease, attempt, _, _ = await keys(fixture, services)
            await resolver.resolve(fixture.identity(), lease, attempt.id)
            for organization, owner, expected_keys, expected_resolutions in (
                (None, None, 0, 0),
                (fixture.organizations[0], None, 1, 0),
                (fixture.organizations[0], fixture.memberships[1], 1, 0),
                (fixture.organizations[1], fixture.memberships[0], 0, 0),
                (fixture.organizations[0], fixture.memberships[0], 1, 1),
                (None, None, 0, 0),
            ):
                async with services.reads.begin() as session:
                    for table in ("model_credentials", "model_key_resolutions"):
                        assert await session.scalar(
                            text(
                                "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class "
                                "WHERE oid = CAST(:table AS regclass)"
                            ),
                            {"table": table},
                        )
                    if organization is not None:
                        await set_tenant_context(session, organization)
                    if owner is not None:
                        await session.execute(
                            text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                            {"owner": str(owner)},
                        )
                    assert (
                        await session.scalar(select(func.count()).select_from(ModelCredential))
                        == expected_keys
                    )
                    assert (
                        await session.scalar(select(func.count()).select_from(ModelKeyResolution))
                        == expected_resolutions
                    )

    asyncio.run(run())


def test_cancellation_after_decrypt_and_audit_flush_never_returns_secret(monkeypatch):
    async def run():
        async with database() as fixture, questions(fixture) as services:
            _, resolver, _, _, _, _, lease, attempt, _, _ = await keys(fixture, services)
            record = AuditRepository.record

            async def cancelled(repository, *args, **kwargs):
                await record(repository, *args, **kwargs)
                raise asyncio.CancelledError()

            monkeypatch.setattr(AuditRepository, "record", cancelled)
            with pytest.raises(asyncio.CancelledError):
                await resolver.resolve(fixture.identity(), lease, attempt.id)
            assert services.unwrapper.calls == 1
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())


def test_database_rechecks_expiry_even_when_application_returns_a_stale_clock(monkeypatch):
    async def run():
        async with database() as fixture, questions(fixture) as services:
            _, resolver, _, _, _, _, lease, attempt, _, _ = await keys(
                fixture, services, job_policy=JobPolicy(job_seconds=5, lease_seconds=2)
            )
            clock = credential_module.database_clock
            frozen = None

            async def stale_clock(session):
                nonlocal frozen
                if frozen is None:
                    frozen = await clock(session)
                return frozen

            decrypt = resolver._decryptor.decrypt

            async def delayed(envelope, context):
                restored = await decrypt(envelope, context)
                await wait_until(fixture, lease.expires_at)
                return restored

            monkeypatch.setattr(credential_module, "database_clock", stale_clock)
            monkeypatch.setattr(resolver._decryptor, "decrypt", delayed)
            with pytest.raises(DBAPIError, match="requires current issued authority"):
                await resolver.resolve(fixture.identity(), lease, attempt.id)
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())


def test_resolution_guard_checks_expiry_after_waiting_for_job_row_lock(monkeypatch):
    async def run():
        async with database() as fixture, questions(fixture) as services:
            _, resolver, _, _, _, _, lease, attempt, _, _ = await keys(
                fixture, services, job_policy=JobPolicy(job_seconds=5, lease_seconds=2)
            )
            decrypted = asyncio.Event()
            decrypt = resolver._decryptor.decrypt

            async def signal(envelope, context):
                restored = await decrypt(envelope, context)
                decrypted.set()
                return restored

            monkeypatch.setattr(resolver._decryptor, "decrypt", signal)
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text("SELECT id FROM analysis_jobs WHERE id = :id FOR UPDATE"),
                    {"id": lease.job_id},
                )
                resolving = asyncio.create_task(
                    resolver.resolve(fixture.identity(), lease, attempt.id)
                )
                await asyncio.wait_for(decrypted.wait(), timeout=5)
                await session.execute(
                    text(
                        "SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM "
                        "(CAST(:deadline AS timestamptz) - clock_timestamp()))) + 0.1)"
                    ),
                    {"deadline": lease.expires_at},
                )
            with pytest.raises(DBAPIError, match="requires current issued authority"):
                await resolving
            assert await count(fixture, ModelKeyResolution) == 0

    asyncio.run(run())
