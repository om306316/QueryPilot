import asyncio
from dataclasses import replace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.models import AnalysisRequest, AuditEvent, Membership, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_questions import (
    QuestionAction,
    QuestionPayload,
    QuestionUnavailable,
)
from backend.app.security.authorization import AccessDenied, Permission, VerifiedIdentity
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.analysis_requests import AnalysisRequestRegistry
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_analysis_questions_postgres import questions

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)

PAYLOAD = QuestionPayload(question="Synthetic private request question.")


async def registry(fixture, sessions):
    async with async_sessionmaker(fixture.engine).begin() as session:
        await session.execute(
            text(f"GRANT SELECT, INSERT ON analysis_requests TO {fixture.quoted_role}")
        )
    return AnalysisRequestRegistry(sessions)


async def request_count(fixture):
    async with async_sessionmaker(fixture.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(AnalysisRequest)
            .where(AnalysisRequest.organization_id.in_(fixture.organizations))
        )


def test_concurrent_registration_and_replay_commit_one_request_and_audit() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            requests = await registry(fixture, services.writes)
            question = await services.writer.create(fixture.identity(), PAYLOAD)
            first, second = await asyncio.gather(
                requests.register(fixture.identity(), question.id),
                requests.register(fixture.identity(), question.id),
            )
            assert first == second
            assert await requests.register(fixture.identity(), question.id) == first
            another = await services.writer.create(fixture.identity(), PAYLOAD)
            other_request = await requests.register(fixture.identity(), another.id)
            assert first.id != other_request.id and first.question_id == question.id
            assert services.unwrapper.calls == 0 and await request_count(fixture) == 2
            async with async_sessionmaker(fixture.engine).begin() as session:
                actions = list(
                    await session.scalars(
                        select(AuditEvent.action).where(AuditEvent.resource_id == first.id)
                    )
                )
                assert actions == [QuestionAction.REQUEST_REGISTERED]

    asyncio.run(run())


def test_unknown_foreign_tenant_and_same_organization_admin_cannot_register_questions() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            requests = await registry(fixture, services.writes)
            question = await services.writer.create(fixture.identity(), PAYLOAD)
            async with async_sessionmaker(fixture.engine).begin() as session:
                session.add(
                    Membership(
                        id=uuid4(),
                        organization_id=fixture.organizations[0],
                        user_id=fixture.users[1],
                        role="ADMIN",
                    )
                )
            for identity, question_id in (
                (fixture.identity(), uuid4()),
                (fixture.identity(1), question.id),
                (VerifiedIdentity(fixture.users[1], fixture.organizations[0]), question.id),
            ):
                with pytest.raises(QuestionUnavailable):
                    await requests.register(identity, question_id)
            assert await request_count(fixture) == 0 and services.unwrapper.calls == 0

    asyncio.run(run())


def test_replay_does_not_rewrite_identity_snapshots_or_create_renewed_authority() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            requests = await registry(fixture, services.writes)
            question = await services.writer.create(fixture.identity(), PAYLOAD)
            original = await requests.register(fixture.identity(), question.id)
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    update(User).where(User.id == fixture.users[0]).values(auth_revision=2)
                )
                await session.execute(
                    update(Membership)
                    .where(Membership.id == fixture.memberships[0])
                    .values(revision=2)
                )
            current = replace(fixture.identity(), auth_revision=2)
            assert await requests.register(current, question.id) == original
            fresh_question = await services.writer.create(current, PAYLOAD)
            fresh = await requests.register(current, fresh_question.id)
            async with async_sessionmaker(fixture.engine).begin() as session:
                old_row = await session.get(AnalysisRequest, original.id)
                fresh_row = await session.get(AnalysisRequest, fresh.id)
                assert old_row is not None and fresh_row is not None
                assert (old_row.user_revision, old_row.membership_revision) == (1, 1)
                assert (fresh_row.user_revision, fresh_row.membership_revision) == (2, 2)

    asyncio.run(run())


@pytest.mark.parametrize("change", ["membership", "user", "auth_revision", "api_key"])
def test_every_replay_reauthenticates_live_identity(change: str) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            requests = await registry(fixture, services.writes)
            question = await services.writer.create(fixture.identity(), PAYLOAD)
            await requests.register(fixture.identity(), question.id)
            identity = fixture.identity()
            async with async_sessionmaker(fixture.engine).begin() as session:
                if change == "membership":
                    await session.execute(
                        update(Membership)
                        .where(Membership.id == fixture.memberships[0])
                        .values(enabled=False, revision=2)
                    )
                elif change == "user":
                    await session.execute(
                        update(User).where(User.id == fixture.users[0]).values(enabled=False)
                    )
                elif change == "auth_revision":
                    await session.execute(
                        update(User).where(User.id == fixture.users[0]).values(auth_revision=2)
                    )
                else:
                    identity = replace(
                        identity,
                        credential_permissions=frozenset({Permission.READ_ORGANIZATION}),
                        credential_id=uuid4(),
                        credential_revision=1,
                    )
            with pytest.raises(AccessDenied):
                await requests.register(identity, question.id)
            assert await request_count(fixture) == 1

    asyncio.run(run())


def test_audit_failure_rolls_back_registration_and_allows_clean_retry(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            requests = await registry(fixture, services.writes)
            question = await services.writer.create(fixture.identity(), PAYLOAD)
            with monkeypatch.context() as patch:
                patch.setattr(
                    AuditRepository, "record", AsyncMock(side_effect=RuntimeError("test-audit"))
                )
                with pytest.raises(RuntimeError, match="test-audit"):
                    await requests.register(fixture.identity(), question.id)
            assert await request_count(fixture) == 0
            receipt = await requests.register(fixture.identity(), question.id)
            assert receipt.question_id == question.id and await request_count(fixture) == 1

    asyncio.run(run())


def test_request_rls_requires_both_scopes_and_does_not_leak_on_connection_reuse() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            requests = await registry(fixture, services.writes)
            question = await services.writer.create(fixture.identity(), PAYLOAD)
            await requests.register(fixture.identity(), question.id)
            pids = []
            for organization, owner, expected in (
                (None, None, 0),
                (fixture.organizations[0], None, 0),
                (fixture.organizations[0], fixture.memberships[1], 0),
                (fixture.organizations[1], fixture.memberships[0], 0),
                (fixture.organizations[0], fixture.memberships[0], 1),
                (None, None, 0),
            ):
                async with services.writes.begin() as session:
                    pids.append(await session.scalar(text("SELECT pg_backend_pid()")))
                    assert (
                        await session.scalar(
                            text(
                                "SELECT rolsuper OR rolbypassrls FROM pg_roles "
                                "WHERE rolname = current_user"
                            )
                        )
                        is False
                    )
                    if organization is not None:
                        await set_tenant_context(session, organization)
                    if owner is not None:
                        await session.execute(
                            text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                            {"owner": str(owner)},
                        )
                    assert (
                        await session.scalar(select(func.count()).select_from(AnalysisRequest))
                        == expected
                    )
            assert len(set(pids)) == 1

    asyncio.run(run())


@pytest.mark.parametrize(
    ("change", "constraint"),
    [
        ("foreign_owner", "fk_request_same_question_owner"),
        ("user_revision", "ck_request_user_revision"),
        ("membership_revision", "ck_request_membership_revision"),
        ("duplicate", "uq_request_question"),
    ],
)
def test_database_ownership_revision_and_idempotency_constraints(
    change: str, constraint: str
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            requests = await registry(fixture, services.writes)
            question = await services.writer.create(fixture.identity(), PAYLOAD)
            receipt = await requests.register(fixture.identity(), question.id)
            async with async_sessionmaker(fixture.engine).begin() as session:
                row = await session.get(AnalysisRequest, receipt.id)
                assert row is not None
                values = {
                    column.name: getattr(row, column.name)
                    for column in AnalysisRequest.__table__.columns
                }
            values["id"] = uuid4()
            if change == "foreign_owner":
                values["organization_id"] = fixture.organizations[1]
                values["creator_membership_id"] = fixture.memberships[1]
                # Another valid question keeps the uniqueness check from masking ownership.
                other = await services.writer.create(fixture.identity(), PAYLOAD)
                values["question_id"] = other.id
            elif change != "duplicate":
                values[change] = 0
            with pytest.raises(IntegrityError, match=constraint):
                async with services.writes.begin() as session:
                    await set_tenant_context(session, values["organization_id"])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                        {"owner": str(values["creator_membership_id"])},
                    )
                    session.add(AnalysisRequest(**values))

    asyncio.run(run())


@pytest.mark.parametrize("scope", ["missing", "foreign_owner", "foreign_tenant"])
def test_request_insert_policy_rejects_missing_or_mismatched_context(scope: str) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            await registry(fixture, services.writes)
            question = await services.writer.create(fixture.identity(), PAYLOAD)
            with pytest.raises(DBAPIError, match="row-level security"):
                async with services.writes.begin() as session:
                    if scope != "missing":
                        organization = fixture.organizations[1 if scope == "foreign_tenant" else 0]
                        owner = fixture.memberships[1 if scope == "foreign_owner" else 0]
                        await set_tenant_context(session, organization)
                        await session.execute(
                            text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                            {"owner": str(owner)},
                        )
                    session.add(
                        AnalysisRequest(
                            id=uuid4(),
                            organization_id=fixture.organizations[0],
                            creator_membership_id=fixture.memberships[0],
                            question_id=question.id,
                            user_revision=1,
                            membership_revision=1,
                            created_at=question.created_at,
                        )
                    )
            assert await request_count(fixture) == 0

    asyncio.run(run())


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE analysis_requests SET user_revision = user_revision WHERE false",
        "DELETE FROM analysis_requests WHERE false",
        "TRUNCATE analysis_requests",
    ],
)
def test_request_immutable_guards_are_reached_with_test_only_privileges(statement: str) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            requests = await registry(fixture, services.writes)
            question = await services.writer.create(fixture.identity(), PAYLOAD)
            await requests.register(fixture.identity(), question.id)
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE, DELETE, TRUNCATE ON analysis_requests "
                        f"TO {fixture.quoted_role}"
                    )
                )
            with pytest.raises(DBAPIError, match="analysis requests cannot be removed or mutated"):
                async with services.writes.begin() as session:
                    await session.execute(text(statement))
            assert await request_count(fixture) == 1

    asyncio.run(run())
