import asyncio
import secrets
from contextlib import asynccontextmanager
from dataclasses import dataclass, replace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from pydantic import SecretBytes
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.connectors.credentials import (
    CredentialDecryptor,
    CredentialEncryptor,
    DevelopmentKeyManager,
)
from backend.app.models import AnalysisQuestion, AuditEvent, Membership, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_questions import (
    QuestionAction,
    QuestionCapacityExceeded,
    QuestionDecryptor,
    QuestionEncryptor,
    QuestionPayload,
    QuestionUnavailable,
)
from backend.app.security.authorization import AccessDenied, Permission, VerifiedIdentity
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.analysis_questions import QuestionReader, QuestionWriter
from backend.tests.tenant_database import DATABASE_URL, Fixture, database

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


class CountingUnwrapper:
    def __init__(self, keys):
        self.keys = keys
        self.calls = 0

    async def unwrap(self, wrapped, context):
        self.calls += 1
        return await self.keys.unwrap(wrapped, context)


@dataclass
class Questions:
    writer: QuestionWriter
    reader: QuestionReader
    writes: async_sessionmaker
    reads: async_sessionmaker
    unwrapper: CountingUnwrapper


@asynccontextmanager
async def questions(fixture: Fixture):
    assert DATABASE_URL is not None
    owners = async_sessionmaker(fixture.engine)
    role = "qp_question_reader_" + uuid4().hex
    quoted = fixture.engine.dialect.identifier_preparer.quote(role)
    async with owners.begin() as session:
        await session.execute(text(f"GRANT INSERT ON analysis_questions TO {fixture.quoted_role}"))
        await session.execute(
            text(
                "GRANT SELECT (id, organization_id, creator_membership_id, slot, created_at) "
                f"ON analysis_questions TO {fixture.quoted_role}"
            )
        )
        await session.execute(
            text(
                f"CREATE ROLE {quoted} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE "
                "NOINHERIT NOBYPASSRLS"
            )
        )
        await session.execute(text(f"GRANT USAGE ON SCHEMA public TO {quoted}"))
        await session.execute(
            text(
                f"GRANT SELECT ON users, organizations, memberships, analysis_questions TO {quoted}"
            )
        )
        await session.execute(text(f"GRANT UPDATE (name) ON organizations TO {quoted}"))
        await session.execute(text(f"GRANT INSERT ON audit_events TO {quoted}"))
    writer_engine = create_async_engine(
        DATABASE_URL,
        hide_parameters=True,
        connect_args={"server_settings": {"role": fixture.role}},
    )
    reader_engine = create_async_engine(
        DATABASE_URL,
        hide_parameters=True,
        pool_size=1,
        max_overflow=0,
        connect_args={"server_settings": {"role": role}},
    )
    writes = async_sessionmaker(writer_engine, expire_on_commit=False)
    reads = async_sessionmaker(reader_engine, expire_on_commit=False)
    keys = DevelopmentKeyManager(
        {"synthetic-question-key": SecretBytes(secrets.token_bytes(32))},
        "synthetic-question-key",
        environment="test",
    )
    unwrapper = CountingUnwrapper(keys)
    try:
        yield Questions(
            QuestionWriter(writes, QuestionEncryptor(CredentialEncryptor(keys))),
            QuestionReader(reads, QuestionDecryptor(CredentialDecryptor(unwrapper))),
            writes,
            reads,
            unwrapper,
        )
    finally:
        await writer_engine.dispose()
        await reader_engine.dispose()
        async with owners.begin() as session:
            await session.execute(text(f"DROP OWNED BY {quoted}"))
            await session.execute(text(f"DROP ROLE {quoted}"))


async def stored_count(fixture: Fixture) -> int:
    async with async_sessionmaker(fixture.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(AnalysisQuestion)
            .where(AnalysisQuestion.organization_id == fixture.organizations[0])
        )


def test_question_ciphertext_owner_read_and_audits_commit_without_writer_unwrap_access() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            payload = QuestionPayload(question="Synthetic private must-not-echo question.")
            receipt = await services.writer.create(fixture.identity(), payload)
            assert not hasattr(receipt, "question") and not hasattr(receipt, "ciphertext")
            assert services.unwrapper.calls == 0
            async with async_sessionmaker(fixture.engine).begin() as session:
                row = await session.get(AnalysisQuestion, receipt.id)
                assert row is not None and row.created_at == receipt.created_at
                assert row.creator_membership_id == fixture.memberships[0]
                assert b"must-not-echo" not in row.ciphertext and row.slot == 1
            assert await services.reader.read(fixture.identity(), receipt.id) == payload
            assert services.unwrapper.calls == 1
            async with services.writes.begin() as session:
                await set_tenant_context(session, fixture.organizations[0])
                with pytest.raises(DBAPIError, match="permission denied"):
                    await session.execute(select(AnalysisQuestion.ciphertext))
            async with async_sessionmaker(fixture.engine).begin() as session:
                events = list(
                    await session.scalars(
                        select(AuditEvent.action)
                        .where(AuditEvent.resource_id == receipt.id)
                        .order_by(AuditEvent.action)
                    )
                )
                assert events == [QuestionAction.CREATED, QuestionAction.READ]

    asyncio.run(run())


def test_same_organization_admin_and_foreign_tenant_cannot_read_or_invoke_unwrap() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            receipt = await services.writer.create(
                fixture.identity(), QuestionPayload(question="Synthetic private question.")
            )
            async with async_sessionmaker(fixture.engine).begin() as session:
                session.add(
                    Membership(
                        id=uuid4(),
                        organization_id=fixture.organizations[0],
                        user_id=fixture.users[1],
                        role="ADMIN",
                    )
                )
            for identity in (
                fixture.identity(1),
                VerifiedIdentity(fixture.users[1], fixture.organizations[0]),
            ):
                with pytest.raises(QuestionUnavailable):
                    await services.reader.read(identity, receipt.id)
            assert services.unwrapper.calls == 0

    asyncio.run(run())


def test_forced_owner_and_tenant_rls_and_single_connection_reuse_have_no_context_leak() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            await services.writer.create(
                fixture.identity(), QuestionPayload(question="Synthetic private question.")
            )
            pids = []
            for organization, owner, expected in (
                (None, None, 0),
                (fixture.organizations[0], None, 0),
                (fixture.organizations[0], fixture.memberships[1], 0),
                (fixture.organizations[1], fixture.memberships[0], 0),
                (fixture.organizations[0], fixture.memberships[0], 1),
                (None, None, 0),
            ):
                async with services.reads.begin() as session:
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
                        await session.scalar(select(func.count()).select_from(AnalysisQuestion))
                        == expected
                    )
            assert len(set(pids)) == 1

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["create", "read"])
def test_failed_audit_prevents_storage_or_plaintext_return(
    operation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            payload = QuestionPayload(question="Synthetic private question.")
            receipt = (
                await services.writer.create(fixture.identity(), payload)
                if operation == "read"
                else None
            )
            before = await stored_count(fixture)
            monkeypatch.setattr(
                AuditRepository, "record", AsyncMock(side_effect=RuntimeError("test-audit"))
            )
            with pytest.raises(RuntimeError, match="test-audit"):
                if receipt is None:
                    await services.writer.create(fixture.identity(), payload)
                else:
                    await services.reader.read(fixture.identity(), receipt.id)
            assert await stored_count(fixture) == before

    asyncio.run(run())


@pytest.mark.parametrize("change", ["membership", "user", "auth_revision"])
def test_live_owner_access_is_rechecked_before_unwrap(change: str) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            receipt = await services.writer.create(
                fixture.identity(), QuestionPayload(question="Synthetic private question.")
            )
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
                else:
                    await session.execute(
                        update(User).where(User.id == fixture.users[0]).values(auth_revision=2)
                    )
            with pytest.raises(AccessDenied):
                await services.reader.read(fixture.identity(), receipt.id)
            assert services.unwrapper.calls == 0

    asyncio.run(run())


def test_api_key_identity_cannot_store_or_read_questions() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            payload = QuestionPayload(question="Synthetic private question.")
            receipt = await services.writer.create(fixture.identity(), payload)
            key_identity = replace(
                fixture.identity(),
                credential_permissions=frozenset({Permission.READ_ORGANIZATION}),
                credential_id=uuid4(),
                credential_revision=1,
            )
            with pytest.raises(QuestionUnavailable):
                await services.writer.create(key_identity, payload)
            with pytest.raises(QuestionUnavailable):
                await services.reader.read(key_identity, receipt.id)
            assert services.unwrapper.calls == 0 and await stored_count(fixture) == 1

    asyncio.run(run())


def test_concurrent_writes_have_unique_monotonic_owner_slots() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            payload = QuestionPayload(question="Synthetic private question.")
            receipts = await asyncio.gather(
                services.writer.create(fixture.identity(), payload),
                services.writer.create(fixture.identity(), payload),
            )
            assert receipts[0].id != receipts[1].id
            async with async_sessionmaker(fixture.engine).begin() as session:
                slots = list(
                    await session.scalars(
                        select(AnalysisQuestion.slot)
                        .where(AnalysisQuestion.organization_id == fixture.organizations[0])
                        .order_by(AnalysisQuestion.slot)
                    )
                )
            assert slots == [1, 2]

    asyncio.run(run())


def test_lifetime_capacity_is_enforced_by_service_and_database_slot_constraint() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            payload = QuestionPayload(question="Synthetic private question.")
            for _ in range(100):
                await services.writer.create(fixture.identity(), payload)
            with pytest.raises(QuestionCapacityExceeded):
                await services.writer.create(fixture.identity(), payload)
            assert await stored_count(fixture) == 100
            other_receipt = await services.writer.create(fixture.identity(1), payload)
            assert await services.reader.read(fixture.identity(1), other_receipt.id) == payload
            with pytest.raises(IntegrityError, match="ck_question_slot"):
                async with async_sessionmaker(fixture.engine).begin() as session:
                    row = await session.scalar(
                        select(AnalysisQuestion).where(
                            AnalysisQuestion.organization_id == fixture.organizations[0]
                        )
                    )
                    assert row is not None
                    values = {
                        column.name: getattr(row, column.name)
                        for column in AnalysisQuestion.__table__.columns
                    }
                    session.add(AnalysisQuestion(**(values | {"id": uuid4(), "slot": 101})))

    asyncio.run(run())


@pytest.mark.parametrize(
    ("changed", "constraint"),
    [
        ({"creator_membership_id": "foreign"}, "fk_question_same_creator"),
        ({"nonce": b"short"}, "ck_question_nonce"),
        ({"ciphertext": b"x" * 16401}, "ck_question_ciphertext"),
        ({"wrapped_key": b""}, "ck_question_wrapped_key"),
        ({"envelope_version": 2}, "ck_question_envelope_version"),
    ],
)
def test_database_ownership_and_envelope_constraints(changed: dict, constraint: str) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            receipt = await services.writer.create(
                fixture.identity(), QuestionPayload(question="Synthetic private question.")
            )
            async with async_sessionmaker(fixture.engine).begin() as session:
                row = await session.get(AnalysisQuestion, receipt.id)
                assert row is not None
                values = {
                    column.name: getattr(row, column.name)
                    for column in AnalysisQuestion.__table__.columns
                }
            changes = dict(changed)
            if changes.get("creator_membership_id") == "foreign":
                changes["creator_membership_id"] = fixture.memberships[1]
            with pytest.raises(IntegrityError, match=constraint):
                async with services.writes.begin() as session:
                    await set_tenant_context(session, fixture.organizations[0])
                    owner = changes.get("creator_membership_id", fixture.memberships[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                        {"owner": str(owner)},
                    )
                    session.add(AnalysisQuestion(**(values | {"id": uuid4(), "slot": 2} | changes)))

    asyncio.run(run())


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE analysis_questions SET slot = slot WHERE false",
        "DELETE FROM analysis_questions WHERE false",
        "TRUNCATE analysis_questions, analysis_requests, analysis_jobs, "
        "model_attempts, model_attempt_observations, intake_checkpoints, model_question_consents, "
        "model_issued_effects, model_key_resolutions, metric_model_consents, "
        "metric_plan_records, query_reservations, source_probe_issued_effects, "
        "source_probe_credential_resolutions, source_probe_estimate_records, "
        "source_probe_driver_observations, source_cost_authorizations, "
        "source_select_issued_effects, source_select_credential_resolutions, source_result_records",
    ],
)
def test_immutable_statement_guards_are_reached_with_test_only_privileges(statement: str) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            await services.writer.create(
                fixture.identity(), QuestionPayload(question="Synthetic private question.")
            )
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE, DELETE, TRUNCATE ON analysis_questions "
                        f"TO {fixture.quoted_role}"
                    )
                )
                await session.execute(
                    text(
                        "GRANT TRUNCATE ON analysis_requests, analysis_jobs, "
                        "model_attempts, model_attempt_observations, intake_checkpoints, "
                        "model_question_consents, model_issued_effects, model_key_resolutions, "
                        "metric_model_consents, metric_plan_records, query_reservations, "
                        "source_probe_issued_effects, source_probe_credential_resolutions, "
                        "source_probe_estimate_records, source_probe_driver_observations, "
                        "source_cost_authorizations, source_select_issued_effects, "
                        "source_select_credential_resolutions, source_result_records "
                        f"TO {fixture.quoted_role}"
                    )
                )
            with pytest.raises(DBAPIError, match="analysis questions cannot be removed or mutated"):
                async with services.writes.begin() as session:
                    await session.execute(text(statement))
            assert await stored_count(fixture) == 1

    asyncio.run(run())
