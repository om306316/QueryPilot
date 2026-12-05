import asyncio
from dataclasses import replace
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.intake.contracts import IntakeFailure, IntakeOutcome, IntakeStatus, UsageLedger
from backend.app.connectors.credentials import CredentialDecryptor, CredentialEncryptor
from backend.app.models import IntakeCheckpoint, Membership, User
from backend.app.security.analysis_jobs import JobPolicy, JobStatus, StaleJobLease
from backend.app.security.analysis_outcomes import (
    IntakeOutcomePayload,
    OutcomeAccountingConflict,
    OutcomeAction,
    OutcomeAlreadyStored,
    OutcomeDecryptor,
    OutcomeEncryptor,
)
from backend.app.security.authorization import AccessDenied
from backend.app.security.model_attempts import ModelObservation
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.analysis_outcomes import IntakeCheckpointReader, IntakeCheckpointWriter
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_analysis_jobs_postgres import wait_until
from backend.tests.test_analysis_outcomes import payload
from backend.tests.test_analysis_questions_postgres import questions
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_model_attempts_postgres import SPEC, ledger

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


async def checkpoints(fixture, services, policy=None):
    jobs, accounting, lease = await ledger(fixture, services, policy)
    async with services.reads.begin() as session:
        reader_role = await session.scalar(text("SELECT current_user"))
    quoted_reader = fixture.engine.dialect.identifier_preparer.quote(reader_role)
    async with async_sessionmaker(fixture.engine).begin() as session:
        await session.execute(text(f"GRANT INSERT ON intake_checkpoints TO {fixture.quoted_role}"))
        await session.execute(
            text(
                "GRANT SELECT (id, organization_id, creator_membership_id, job_id) "
                f"ON intake_checkpoints TO {fixture.quoted_role}"
            )
        )
        await session.execute(text(f"GRANT SELECT ON intake_checkpoints TO {quoted_reader}"))
    writer = IntakeCheckpointWriter(
        services.writes, OutcomeEncryptor(CredentialEncryptor(services.unwrapper.keys))
    )
    reader = IntakeCheckpointReader(
        services.reads, OutcomeDecryptor(CredentialDecryptor(services.unwrapper))
    )
    return jobs, accounting, lease, writer, reader


async def count(fixture):
    async with async_sessionmaker(fixture.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(IntakeCheckpoint)
            .where(IntakeCheckpoint.organization_id == fixture.organizations[0])
        )


def test_checkpoint_roundtrip_is_immutable_wrap_only_and_not_job_completion() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs, _, lease, writer, reader = await checkpoints(fixture, services)
            receipt = await writer.create(fixture.identity(), lease, payload())
            assert await reader.read(fixture.identity(), lease.job_id) == payload()
            assert (await jobs.get(fixture.identity(), lease.job_id)).status == JobStatus.RUNNING
            with pytest.raises(OutcomeAlreadyStored):
                await writer.create(fixture.identity(), lease, payload())
            assert await count(fixture) == 1
            async with async_sessionmaker(fixture.engine).begin() as session:
                stored = await session.get(IntakeCheckpoint, receipt.id)
                assert stored is not None and b"clarification" not in stored.ciphertext
            with pytest.raises(DBAPIError, match="permission denied"):
                async with services.writes.begin() as session:
                    await session.execute(text("SELECT ciphertext FROM intake_checkpoints"))

    asyncio.run(run())


@pytest.mark.parametrize("changed", ["calls", "inputs", "outputs", "observed"])
def test_checkpoint_rejects_fabricated_or_missing_accounting(changed: str) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, _, lease, writer, _ = await checkpoints(fixture, services)
            original = payload().outcome
            usage = UsageLedger(
                known_input_tokens=1 if changed == "inputs" else 0,
                known_output_tokens=1 if changed == "outputs" else 0,
                fully_observed=changed != "observed",
            )
            altered = IntakeOutcome.model_validate(
                original.model_dump() | {"calls": 1 if changed == "calls" else 0, "usage": usage}
            )
            with pytest.raises(OutcomeAccountingConflict):
                await writer.create(
                    fixture.identity(), lease, IntakeOutcomePayload(outcome=altered)
                )
            assert await count(fixture) == 0

    asyncio.run(run())


def test_unknown_accounting_checkpoint_preserves_its_snapshot_after_late_settlement() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease, writer, reader = await checkpoints(fixture, services)
            attempt = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            await accounting.observe(
                fixture.identity(), lease, attempt.id, ModelObservation(outcome="cancelled")
            )
            original = IntakeOutcomePayload(
                outcome=IntakeOutcome(
                    status=IntakeStatus.FAILED,
                    question_class=None,
                    failure=IntakeFailure.DEADLINE,
                    calls=1,
                    usage=UsageLedger(fully_observed=False),
                )
            )
            await writer.create(fixture.identity(), lease, original)
            await accounting.observe(
                fixture.identity(),
                lease,
                attempt.id,
                ModelObservation(outcome="cancelled", input_tokens=5, output_tokens=2),
            )
            assert (await accounting.usage(fixture.identity(), lease.job_id)).fully_observed
            assert await reader.read(fixture.identity(), lease.job_id) == original

    asyncio.run(run())


def test_foreign_admin_and_wrong_lease_do_not_create_or_unwrap_checkpoints() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, _, lease, writer, reader = await checkpoints(fixture, services)
            await writer.create(fixture.identity(), lease, payload())
            with pytest.raises(AccessDenied):
                await reader.read(fixture.identity(1), lease.job_id)
            assert services.unwrapper.calls == 0
            with pytest.raises(StaleJobLease):
                await writer.create(fixture.identity(), replace(lease, token=uuid4()), payload())

    asyncio.run(run())


def test_requested_cancellation_blocks_checkpoint_creation() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs, _, lease, writer, _ = await checkpoints(fixture, services)
            await jobs.cancel(fixture.identity(), lease.job_id)
            with pytest.raises(StaleJobLease):
                await writer.create(fixture.identity(), lease, payload())
            assert await count(fixture) == 0

    asyncio.run(run())


def test_database_checks_lease_expiry_after_outcome_encryption(monkeypatch) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, _, lease, writer, _ = await checkpoints(
                fixture, services, JobPolicy(job_seconds=5, lease_seconds=2)
            )
            encrypt = writer._encryptor.encrypt

            async def delayed_encrypt(value, context):
                result = await encrypt(value, context)
                await wait_until(fixture, lease.expires_at)
                return result

            monkeypatch.setattr(writer._encryptor, "encrypt", delayed_encrypt)
            with pytest.raises(DBAPIError, match="requires a live running lease"):
                await writer.create(fixture.identity(), lease, payload())
            assert await count(fixture) == 0

    asyncio.run(run())


def test_checkpoint_deadline_is_checked_after_waiting_for_the_job_row_lock(monkeypatch) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, _, lease, writer, _ = await checkpoints(
                fixture, services, JobPolicy(job_seconds=5, lease_seconds=3)
            )
            encrypted = asyncio.Event()
            encrypt = writer._encryptor.encrypt

            async def signal_encrypt(value, context):
                result = await encrypt(value, context)
                encrypted.set()
                return result

            monkeypatch.setattr(writer._encryptor, "encrypt", signal_encrypt)
            task = None
            try:
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        text("SELECT id FROM analysis_jobs WHERE id = :job FOR UPDATE"),
                        {"job": lease.job_id},
                    )
                    task = asyncio.create_task(writer.create(fixture.identity(), lease, payload()))
                    async with asyncio.timeout(5):
                        await encrypted.wait()
                    await session.execute(
                        text(
                            "SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM "
                            "(CAST(:expiry AS timestamptz) - clock_timestamp())) + 0.05))"
                        ),
                        {"expiry": lease.expires_at},
                    )
                with pytest.raises(DBAPIError, match="requires a live running lease"):
                    await task
            finally:
                if task is not None and not task.done():
                    task.cancel()
                    await asyncio.gather(task, return_exceptions=True)
            assert await count(fixture) == 0

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["store", "read"])
def test_deferred_audit_commit_failure_prevents_receipt_and_plaintext(operation: str) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, _, lease, writer, reader = await checkpoints(fixture, services)
            if operation == "read":
                await writer.create(fixture.identity(), lease, payload())
            action = OutcomeAction.STORED if operation == "store" else OutcomeAction.READ
            async with deferred_audit_failure(fixture, action):
                with pytest.raises(DBAPIError, match="deferred audit"):
                    if operation == "store":
                        await writer.create(fixture.identity(), lease, payload())
                    else:
                        await reader.read(fixture.identity(), lease.job_id)
            assert await count(fixture) == (1 if operation == "read" else 0)

    asyncio.run(run())


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE intake_checkpoints SET known_input_tokens = known_input_tokens",
        "DELETE FROM intake_checkpoints",
        "TRUNCATE intake_checkpoints",
    ],
)
def test_database_checkpoint_immutability(statement: str) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, _, lease, writer, _ = await checkpoints(fixture, services)
            await writer.create(fixture.identity(), lease, payload())
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text(
                        f"GRANT SELECT, UPDATE, DELETE, TRUNCATE ON intake_checkpoints "
                        f"TO {fixture.quoted_role}"
                    )
                )
            with pytest.raises(DBAPIError, match="intake checkpoints are immutable"):
                async with services.writes.begin() as session:
                    await set_tenant_context(session, fixture.organizations[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                        {"owner": str(fixture.memberships[0])},
                    )
                    await session.execute(text(statement))
            assert await count(fixture) == 1

    asyncio.run(run())


def test_checkpoint_rls_is_forced_and_reader_context_resets_in_reused_pool() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, _, lease, writer, _ = await checkpoints(fixture, services)
            await writer.create(fixture.identity(), lease, payload())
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
                    assert await session.scalar(
                        text(
                            "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class "
                            "WHERE oid = 'intake_checkpoints'::regclass"
                        )
                    )
                    pids.append(await session.scalar(text("SELECT pg_backend_pid()")))
                    if organization is not None:
                        await set_tenant_context(session, organization)
                    if owner is not None:
                        await session.execute(
                            text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                            {"owner": str(owner)},
                        )
                    assert (
                        await session.scalar(select(func.count()).select_from(IntakeCheckpoint))
                        == expected
                    )
            assert len(set(pids)) == 1

    asyncio.run(run())


@pytest.mark.parametrize("revision", ["user", "membership"])
def test_stale_request_revisions_cannot_produce_checkpoints(revision: str) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, _, lease, writer, _ = await checkpoints(fixture, services)
            identity = fixture.identity()
            async with async_sessionmaker(fixture.engine).begin() as session:
                if revision == "user":
                    await session.execute(
                        update(User)
                        .where(User.id == fixture.users[0])
                        .values(auth_revision=User.auth_revision + 1)
                    )
                    identity = replace(identity, auth_revision=2)
                else:
                    await session.execute(
                        update(Membership)
                        .where(Membership.id == fixture.memberships[0])
                        .values(revision=Membership.revision + 1)
                    )
            with pytest.raises(AccessDenied):
                await writer.create(identity, lease, payload())
            assert await count(fixture) == 0

    asyncio.run(run())


def test_known_settlement_history_is_not_double_counted_in_checkpoint_guard() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease, writer, reader = await checkpoints(fixture, services)
            attempt = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            await accounting.observe(
                fixture.identity(), lease, attempt.id, ModelObservation(outcome="cancelled")
            )
            await accounting.observe(
                fixture.identity(),
                lease,
                attempt.id,
                ModelObservation(outcome="cancelled", input_tokens=5, output_tokens=2),
            )
            original = IntakeOutcomePayload(
                outcome=IntakeOutcome(
                    status=IntakeStatus.FAILED,
                    question_class=None,
                    failure=IntakeFailure.DEADLINE,
                    calls=1,
                    usage=UsageLedger(known_input_tokens=5, known_output_tokens=2),
                )
            )
            await writer.create(fixture.identity(), lease, original)
            assert await reader.read(fixture.identity(), lease.job_id) == original

    asyncio.run(run())


def test_raw_insert_cannot_fabricate_checkpoint_accounting() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, _, lease, writer, _ = await checkpoints(fixture, services)
            receipt = await writer.create(fixture.identity(), lease, payload())
            async with async_sessionmaker(fixture.engine).begin() as session:
                row = await session.get(IntakeCheckpoint, receipt.id)
                assert row is not None
                values = {
                    column.name: getattr(row, column.name)
                    for column in IntakeCheckpoint.__table__.columns
                }
            _, _, second = await ledger(fixture, services)
            with pytest.raises(DBAPIError, match="accounting disagrees with ledger"):
                async with services.writes.begin() as session:
                    await set_tenant_context(session, fixture.organizations[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                        {"owner": str(fixture.memberships[0])},
                    )
                    session.add(
                        IntakeCheckpoint(
                            **(
                                values
                                | {
                                    "id": uuid4(),
                                    "job_id": second.job_id,
                                    "lease_token": second.token,
                                    "known_input_tokens": 1,
                                }
                            )
                        )
                    )
            assert await count(fixture) == 1

    asyncio.run(run())
