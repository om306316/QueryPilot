import asyncio
from contextlib import asynccontextmanager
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
    QuestionProtectionError,
    QuestionUnavailable,
)
from backend.app.security.authorization import AccessDenied, Permission, VerifiedIdentity
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.analysis_requests import AnalysisRequestRegistry
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_analysis_questions_postgres import questions, stored_count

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


@asynccontextmanager
async def deferred_audit_failure(fixture, action):
    name = "qp_deferred_audit_" + uuid4().hex
    async with async_sessionmaker(fixture.engine).begin() as session:
        await session.execute(
            text(
                f"CREATE FUNCTION public.{name}() RETURNS trigger "
                "LANGUAGE plpgsql SET search_path = pg_catalog AS $$ "
                "BEGIN RAISE EXCEPTION 'synthetic deferred audit rejection'; END; $$"
            )
        )
        await session.execute(
            text(
                f"CREATE CONSTRAINT TRIGGER {name} AFTER INSERT ON audit_events "
                "DEFERRABLE INITIALLY DEFERRED FOR EACH ROW "
                f"WHEN (NEW.organization_id = '{fixture.organizations[0]}'::uuid "
                f"AND NEW.action = '{action.value}') "
                f"EXECUTE FUNCTION public.{name}()"
            )
        )
    try:
        yield
    finally:
        async with async_sessionmaker(fixture.engine).begin() as session:
            await session.execute(text(f"DROP TRIGGER {name} ON audit_events"))
            await session.execute(text(f"DROP FUNCTION public.{name}()"))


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


@pytest.mark.parametrize("operation", ["create", "read", "register"])
def test_deferred_audit_commit_failure_cannot_publish_storage_or_plaintext(
    operation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            requests = await registry(fixture, services.writes)
            question = (
                await services.writer.create(fixture.identity(), PAYLOAD)
                if operation != "create"
                else None
            )
            action = {
                "create": QuestionAction.CREATED,
                "read": QuestionAction.READ,
                "register": QuestionAction.REQUEST_REGISTERED,
            }[operation]
            original = AuditRepository.record
            flushed = False

            async def track_flush(repository, *args, **kwargs):
                nonlocal flushed
                result = await original(repository, *args, **kwargs)
                flushed = True
                return result

            monkeypatch.setattr(AuditRepository, "record", track_flush)
            async with deferred_audit_failure(fixture, action):
                with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                    if question is None:
                        await services.writer.create(fixture.identity(), PAYLOAD)
                    elif operation == "read":
                        await services.reader.read(fixture.identity(), question.id)
                    else:
                        await requests.register(fixture.identity(), question.id)
                assert flushed
                assert await stored_count(fixture) == (0 if question is None else 1)
                assert await request_count(fixture) == 0
                async with async_sessionmaker(fixture.engine).begin() as session:
                    assert (
                        await session.scalar(
                            select(func.count())
                            .select_from(AuditEvent)
                            .where(
                                AuditEvent.organization_id == fixture.organizations[0],
                                AuditEvent.action == action,
                            )
                        )
                        == 0
                    )

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["create", "read"])
def test_caller_cancellation_rolls_back_flushed_audit_and_never_returns_plaintext(
    operation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            question = (
                await services.writer.create(fixture.identity(), PAYLOAD)
                if operation == "read"
                else None
            )
            original = AuditRepository.record
            entered = asyncio.Event()

            async def pause_after_flush(repository, *args, **kwargs):
                await original(repository, *args, **kwargs)
                entered.set()
                await asyncio.Event().wait()

            monkeypatch.setattr(AuditRepository, "record", pause_after_flush)
            action = (
                services.writer.create(fixture.identity(), PAYLOAD)
                if question is None
                else services.reader.read(fixture.identity(), question.id)
            )
            task = asyncio.create_task(action)
            try:
                await asyncio.wait_for(entered.wait(), timeout=5)
                task.cancel()
                with pytest.raises(asyncio.CancelledError):
                    await task
                assert await stored_count(fixture) == (0 if question is None else 1)
                async with async_sessionmaker(fixture.engine).begin() as session:
                    assert await session.scalar(
                        select(func.count())
                        .select_from(AuditEvent)
                        .where(AuditEvent.organization_id == fixture.organizations[0])
                    ) == (0 if question is None else 1)
            finally:
                if not task.done():
                    task.cancel()
                    with pytest.raises(asyncio.CancelledError):
                        await task

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["create", "read"])
def test_real_cryptographic_deadline_cancels_dependency_and_rolls_back(
    operation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            question = (
                await services.writer.create(fixture.identity(), PAYLOAD)
                if operation == "read"
                else None
            )
            cancelled = False

            async def stalled(*args, **kwargs):
                nonlocal cancelled
                try:
                    await asyncio.Event().wait()
                except asyncio.CancelledError:
                    cancelled = True
                    raise

            if question is None:
                monkeypatch.setattr(services.writer._encryptor, "encrypt", stalled)
                action = services.writer.create(fixture.identity(), PAYLOAD)
            else:
                monkeypatch.setattr(services.reader._decryptor, "decrypt", stalled)
                action = services.reader.read(fixture.identity(), question.id)
            with pytest.raises(QuestionProtectionError):
                await asyncio.wait_for(action, timeout=10)
            assert cancelled
            assert await stored_count(fixture) == (0 if question is None else 1)
            async with async_sessionmaker(fixture.engine).begin() as session:
                assert await session.scalar(
                    select(func.count())
                    .select_from(AuditEvent)
                    .where(AuditEvent.organization_id == fixture.organizations[0])
                ) == (0 if question is None else 1)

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
        "TRUNCATE analysis_requests, analysis_jobs, model_attempts, model_attempt_observations, "
        "intake_checkpoints, model_question_consents, model_issued_effects, model_key_resolutions, "
        "metric_model_consents, metric_plan_records, query_reservations, "
        "source_probe_issued_effects, source_probe_credential_resolutions, "
        "source_probe_estimate_records, source_probe_driver_observations, "
        "source_cost_authorizations, source_select_issued_effects, "
        "source_select_credential_resolutions, source_result_records",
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
                await session.execute(
                    text(
                        "GRANT TRUNCATE ON analysis_jobs, model_attempts, "
                        "model_attempt_observations, intake_checkpoints, model_question_consents, "
                        "model_issued_effects, model_key_resolutions, metric_model_consents, "
                        "metric_plan_records, query_reservations, source_probe_issued_effects, "
                        "source_probe_credential_resolutions, source_probe_estimate_records, "
                        "source_probe_driver_observations, source_cost_authorizations, "
                        "source_select_issued_effects, source_select_credential_resolutions, "
                        "source_result_records "
                        f"TO {fixture.quoted_role}"
                    )
                )
            with pytest.raises(DBAPIError, match="analysis requests cannot be removed or mutated"):
                async with services.writes.begin() as session:
                    await session.execute(text(statement))
            assert await request_count(fixture) == 1

    asyncio.run(run())
