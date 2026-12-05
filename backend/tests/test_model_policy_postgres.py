import asyncio
from datetime import timedelta
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.models import (
    Membership,
    ModelProfile,
    ModelProfileRevocation,
    ModelQuestionConsent,
    User,
)
from backend.app.security.authorization import AccessDenied, Role, VerifiedIdentity
from backend.app.security.model_policy import (
    ModelPolicyAction,
    ModelPolicyConflict,
    ModelPolicyUnavailable,
)
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.analysis_jobs import database_clock
from backend.app.services.model_policy import ModelPolicyService
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_analysis_jobs_postgres import request, wait_until
from backend.tests.test_analysis_questions_postgres import questions
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_model_policy import profile

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


async def policy(fixture, services):
    parent = await request(fixture, services)
    async with async_sessionmaker(fixture.engine).begin() as session:
        await session.execute(
            text(
                "GRANT SELECT, INSERT ON model_profiles, model_profile_revocations, "
                f"model_question_consents TO {fixture.quoted_role}"
            )
        )
        session.add(
            Membership(
                id=uuid4(),
                organization_id=fixture.organizations[0],
                user_id=fixture.users[1],
                role=Role.ADMIN,
                enabled=True,
                revision=1,
            )
        )
    administrator = VerifiedIdentity(fixture.users[1], fixture.organizations[0])
    service = ModelPolicyService(services.writes)
    configuration = profile()
    registered = await service.register(administrator, configuration)
    return service, parent, registered, configuration, administrator


async def count(fixture, model):
    async with async_sessionmaker(fixture.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(model)
            .where(model.organization_id == fixture.organizations[0])
        )


def test_owner_consent_is_exact_idempotent_and_does_not_renew_or_switch_profile() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            service, parent, registered, configuration, admin = await policy(fixture, services)
            granted = await service.consent(fixture.identity(), parent.id, registered.id)
            assert granted.scope == "question_text_only"
            assert await service.consent(fixture.identity(), parent.id, registered.id) == granted
            assert await service.resolve(fixture.identity(), parent.id) == (granted, configuration)
            other = await service.register(admin, configuration)
            with pytest.raises(ModelPolicyConflict):
                await service.consent(fixture.identity(), parent.id, other.id)
            assert await count(fixture, ModelQuestionConsent) == 1
            assert services.unwrapper.calls == 0

    asyncio.run(run())


def test_same_tenant_admin_cannot_consent_to_another_owners_question() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            service, parent, registered, _, administrator = await policy(fixture, services)
            with pytest.raises(AccessDenied):
                await service.consent(administrator, parent.id, registered.id)
            with pytest.raises(AccessDenied):
                await service.consent(fixture.identity(1), parent.id, registered.id)
            assert await count(fixture, ModelQuestionConsent) == 0

    asyncio.run(run())


def test_policy_revocation_is_irreversible_and_invalidates_existing_consent() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            service, parent, registered, _, admin = await policy(fixture, services)
            await service.consent(fixture.identity(), parent.id, registered.id)
            await service.revoke(admin, registered.id)
            await service.revoke(admin, registered.id)
            with pytest.raises(ModelPolicyUnavailable):
                await service.resolve(fixture.identity(), parent.id)
            with pytest.raises(ModelPolicyUnavailable):
                await service.consent(fixture.identity(), parent.id, registered.id)
            assert await count(fixture, ModelProfileRevocation) == 1

    asyncio.run(run())


@pytest.mark.parametrize("change", ["user_revision", "member_revision", "disabled", "role"])
def test_profile_registrar_changes_invalidate_policy_without_changing_question_owner(
    change,
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            service, parent, registered, _, admin = await policy(fixture, services)
            await service.consent(fixture.identity(), parent.id, registered.id)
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
                        "role": {"role": Role.ANALYST},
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
                await service.resolve(fixture.identity(), parent.id)

    asyncio.run(run())


def test_nonadmin_cannot_register_or_revoke_policy() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            service, _, registered, configuration, _ = await policy(fixture, services)
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    update(Membership)
                    .where(Membership.id == fixture.memberships[0])
                    .values(role=Role.ANALYST, revision=Membership.revision + 1)
                )
            with pytest.raises(ModelPolicyUnavailable):
                await service.register(fixture.identity(), configuration)
            with pytest.raises(ModelPolicyUnavailable):
                await service.revoke(fixture.identity(), registered.id)

    asyncio.run(run())


def test_consent_is_clipped_to_profile_expiry_and_cannot_be_renewed_after_expiry() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            service, parent, registered, _, _ = await policy(fixture, services)
            async with async_sessionmaker(fixture.engine).begin() as session:
                row = await session.get(ModelProfile, registered.id)
                assert row is not None
                values = {
                    column.name: getattr(row, column.name)
                    for column in ModelProfile.__table__.columns
                }
                now = await database_clock(session)
                expiry = now + timedelta(seconds=2)
                short_id = uuid4()
                session.add(
                    ModelProfile(
                        **(
                            values
                            | {
                                "id": short_id,
                                "slot": 2,
                                "created_at": now,
                                "expires_at": expiry,
                            }
                        )
                    )
                )
            granted = await service.consent(fixture.identity(), parent.id, short_id)
            assert granted.expires_at == expiry
            await wait_until(fixture, expiry)
            with pytest.raises(ModelPolicyUnavailable):
                await service.resolve(fixture.identity(), parent.id)
            with pytest.raises(ModelPolicyUnavailable):
                await service.consent(fixture.identity(), parent.id, short_id)

    asyncio.run(run())


@pytest.mark.parametrize(
    "action",
    [
        ModelPolicyAction.REGISTERED,
        ModelPolicyAction.CONSENTED,
        ModelPolicyAction.REVOKED,
    ],
)
def test_policy_receipts_and_revocation_do_not_escape_deferred_audit_failure(action) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            service, parent, registered, configuration, admin = await policy(fixture, services)
            async with deferred_audit_failure(fixture, action):
                with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                    if action == ModelPolicyAction.REGISTERED:
                        await service.register(admin, configuration)
                    elif action == ModelPolicyAction.CONSENTED:
                        await service.consent(fixture.identity(), parent.id, registered.id)
                    else:
                        await service.revoke(admin, registered.id)
            assert await count(fixture, ModelProfile) == 1
            assert await count(fixture, ModelProfileRevocation) == 0
            assert await count(fixture, ModelQuestionConsent) == 0

    asyncio.run(run())


@pytest.mark.parametrize(
    "table",
    [
        "model_profiles",
        "model_profile_revocations",
        "model_question_consents",
    ],
)
def test_model_policy_records_cannot_be_mutated(table) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            service, parent, registered, _, admin = await policy(fixture, services)
            await service.consent(fixture.identity(), parent.id, registered.id)
            await service.revoke(admin, registered.id)
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(text(f"GRANT UPDATE ON {table} TO {fixture.quoted_role}"))
            with pytest.raises(DBAPIError, match="model policy records are immutable"):
                async with services.writes.begin() as session:
                    await set_tenant_context(session, fixture.organizations[0])
                    await session.execute(text(f"UPDATE {table} SET id = id"))

    asyncio.run(run())


def test_profile_and_owner_consent_rls_are_forced_and_context_is_transaction_local() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            service, parent, registered, _, _ = await policy(fixture, services)
            await service.consent(fixture.identity(), parent.id, registered.id)
            for organization, owner, profiles, consents in (
                (None, None, 0, 0),
                (fixture.organizations[1], fixture.memberships[1], 0, 0),
                (fixture.organizations[0], None, 1, 0),
                (fixture.organizations[0], fixture.memberships[1], 1, 0),
                (fixture.organizations[0], fixture.memberships[0], 1, 1),
                (None, None, 0, 0),
            ):
                async with services.writes.begin() as session:
                    assert (
                        await session.scalar(
                            text(
                                "SELECT count(*) FROM pg_class WHERE oid IN "
                                "('model_profiles'::regclass, "
                                "'model_profile_revocations'::regclass, "
                                "'model_question_consents'::regclass) "
                                "AND relrowsecurity AND relforcerowsecurity"
                            )
                        )
                        == 3
                    )
                    if organization is not None:
                        await set_tenant_context(session, organization)
                    if owner is not None:
                        await session.execute(
                            text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                            {"owner": str(owner)},
                        )
                    for model, expected in (
                        (ModelProfile, profiles),
                        (ModelQuestionConsent, consents),
                    ):
                        assert (
                            await session.scalar(select(func.count()).select_from(model))
                            == expected
                        )

    asyncio.run(run())
