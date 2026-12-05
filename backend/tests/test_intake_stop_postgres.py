import asyncio
from dataclasses import replace
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from sqlalchemy import text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.analytics.calendar import complete_calendar_months
from ai_engine.intake.contracts import (
    ClarificationField,
    IntakeFailure,
    IntakeOutcome,
    IntakeStatus,
    IntentCandidate,
    MetricReference,
    QuestionClass,
    UsageLedger,
)
from backend.app.models import AnalysisJob, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import (
    JobAction,
    JobNotClaimable,
    JobPolicy,
    JobReason,
    JobStatus,
    StaleJobLease,
)
from backend.app.security.analysis_outcomes import (
    IntakeOutcomePayload,
    OutcomeAction,
    OutcomeStopConflict,
)
from backend.app.security.authorization import AccessDenied
from backend.app.security.model_attempts import ModelObservation
from backend.app.services import analysis_jobs as job_module
from backend.app.services.analysis_jobs import (
    load_owned_job,
    stop_intake_in_transaction,
)
from backend.app.services.analysis_questions import load_question_owner
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_analysis_jobs_postgres import wait_until
from backend.tests.test_analysis_outcomes import payload
from backend.tests.test_analysis_questions_postgres import questions
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_intake_checkpoints_postgres import checkpoints, count
from backend.tests.test_model_attempts_postgres import SPEC

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


async def stopping(fixture, services, policy=None):
    result = await checkpoints(fixture, services, policy)
    async with async_sessionmaker(fixture.engine).begin() as session:
        await session.execute(
            text(
                "GRANT SELECT (lease_token, status, model_calls, known_input_tokens, "
                "known_output_tokens, fully_observed) ON intake_checkpoints "
                f"TO {fixture.quoted_role}"
            )
        )
    return result


@pytest.mark.parametrize(
    "status",
    [
        IntakeStatus.CLARIFICATION,
        IntakeStatus.REJECTED,
        IntakeStatus.UNSUPPORTED,
        IntakeStatus.FAILED,
    ],
)
def test_non_candidate_checkpoint_and_stop_are_atomic_and_cannot_renew_authority(status):
    async def run():
        async with database() as fixture, questions(fixture) as services:
            jobs, accounting, lease, writer, reader = await stopping(fixture, services)
            outcome = IntakeOutcomePayload(
                outcome=IntakeOutcome(
                    status=status,
                    question_class=None,
                    clarification=(ClarificationField.QUESTION,)
                    if status == IntakeStatus.CLARIFICATION
                    else (),
                    failure=IntakeFailure.DEADLINE if status == IntakeStatus.FAILED else None,
                    calls=0,
                    usage=UsageLedger(),
                )
            )
            await writer.create(fixture.identity(), lease, outcome, stop_intake=True)
            snapshot = await jobs.get(fixture.identity(), lease.job_id)
            assert snapshot.status == JobStatus.INTAKE_STOPPED
            assert snapshot.reason == JobReason.INTAKE_BOUNDARY
            assert snapshot.revision == 3 and snapshot.finished_at is not None
            assert snapshot.lease_expires_at == lease.expires_at
            assert await reader.read(fixture.identity(), lease.job_id) == outcome
            with pytest.raises(JobNotClaimable):
                await jobs.claim(fixture.identity(), lease.job_id)
            with pytest.raises(StaleJobLease):
                await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            with pytest.raises(StaleJobLease):
                await jobs.fail(fixture.identity(), lease)
            assert await jobs.cancel(fixture.identity(), lease.job_id) == snapshot
            assert await jobs.reconcile(fixture.identity(), lease.job_id) == snapshot
            assert await count(fixture) == 1

    asyncio.run(run())


def test_unknown_usage_is_preserved_after_intake_stop_and_late_settlement_does_not_reopen_it():
    async def run():
        async with database() as fixture, questions(fixture) as services:
            jobs, accounting, lease, writer, reader = await stopping(fixture, services)
            attempt = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            await accounting.observe(
                fixture.identity(), lease, attempt.id, ModelObservation(outcome="cancelled")
            )
            outcome = IntakeOutcomePayload(
                outcome=IntakeOutcome(
                    status=IntakeStatus.FAILED,
                    question_class=None,
                    failure=IntakeFailure.DEADLINE,
                    calls=1,
                    usage=UsageLedger(fully_observed=False),
                )
            )
            await writer.create(fixture.identity(), lease, outcome, stop_intake=True)
            stopped = await jobs.get(fixture.identity(), lease.job_id)
            assert stopped.status == JobStatus.INTAKE_STOPPED
            await accounting.observe(
                fixture.identity(),
                lease,
                attempt.id,
                ModelObservation(outcome="cancelled", input_tokens=12, output_tokens=2),
            )
            assert (await accounting.usage(fixture.identity(), lease.job_id)).fully_observed
            assert await reader.read(fixture.identity(), lease.job_id) == outcome
            assert await jobs.reconcile(fixture.identity(), lease.job_id) == stopped

    asyncio.run(run())


def test_intake_stop_survives_original_lease_expiry_without_claiming_remote_completion():
    async def run():
        async with database() as fixture, questions(fixture) as services:
            jobs, _, lease, writer, _ = await stopping(
                fixture, services, JobPolicy(job_seconds=5, lease_seconds=2)
            )
            await writer.create(fixture.identity(), lease, payload(), stop_intake=True)
            stopped = await jobs.get(fixture.identity(), lease.job_id)
            await wait_until(fixture, lease.expires_at)
            assert await jobs.reconcile(fixture.identity(), lease.job_id) == stopped
            assert stopped.status == JobStatus.INTAKE_STOPPED

    asyncio.run(run())


@pytest.mark.parametrize("change", ["cancelled", "lease", "foreign"])
def test_stale_or_foreign_intake_stop_cannot_store_or_close_a_job(change):
    async def run():
        async with database() as fixture, questions(fixture) as services:
            jobs, _, lease, writer, _ = await stopping(fixture, services)
            if change == "cancelled":
                await jobs.cancel(fixture.identity(), lease.job_id)
            with pytest.raises((AccessDenied, StaleJobLease)):
                await writer.create(
                    fixture.identity(1) if change == "foreign" else fixture.identity(),
                    replace(lease, token=uuid4()) if change == "lease" else lease,
                    payload(),
                    stop_intake=True,
                )
            assert await count(fixture) == 0
            assert (
                await jobs.get(fixture.identity(), lease.job_id)
            ).status != JobStatus.INTAKE_STOPPED

    asyncio.run(run())


def test_candidate_cannot_be_promoted_to_a_stopped_intake_by_service_or_direct_sql():
    async def run():
        async with database() as fixture, questions(fixture) as services:
            jobs, _, lease, writer, _ = await stopping(fixture, services)
            candidate = IntakeOutcomePayload(
                outcome=IntakeOutcome(
                    status=IntakeStatus.CANDIDATE,
                    question_class=QuestionClass.AGGREGATION,
                    candidate=IntentCandidate(
                        metrics=(MetricReference(id="revenue", revision=1),),
                        dimensions=(),
                        currency="USD",
                        calendar=complete_calendar_months(
                            reference_clock=datetime(2026, 12, 1, tzinfo=UTC),
                            timezone="UTC",
                            count=1,
                        ),
                    ),
                    calls=0,
                    usage=UsageLedger(),
                )
            )
            with pytest.raises(OutcomeStopConflict):
                await writer.create(fixture.identity(), lease, candidate, stop_intake=True)
            assert await count(fixture) == 0
            await writer.create(fixture.identity(), lease, candidate)
            with pytest.raises(DBAPIError, match="requires an agreeing non-candidate checkpoint"):
                async with services.writes.begin() as session:
                    access = await load_question_owner(session, fixture.identity())
                    job = await load_owned_job(session, access, lease.job_id)
                    await stop_intake_in_transaction(session, access, job, lease)
            assert (await jobs.get(fixture.identity(), lease.job_id)).status == JobStatus.RUNNING

    asyncio.run(run())


def test_deferred_stop_audit_failure_rolls_back_checkpoint_and_job_transition():
    async def run():
        async with database() as fixture, questions(fixture) as services:
            jobs, _, lease, writer, _ = await stopping(fixture, services)
            async with deferred_audit_failure(fixture, JobAction.INTAKE_STOPPED):
                with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                    await writer.create(fixture.identity(), lease, payload(), stop_intake=True)
            assert await count(fixture) == 0
            assert (await jobs.get(fixture.identity(), lease.job_id)).status == JobStatus.RUNNING

    asyncio.run(run())


def test_database_stop_requires_current_request_authority_after_encryption(monkeypatch):
    async def run():
        async with database() as fixture, questions(fixture) as services:
            jobs, _, lease, writer, _ = await stopping(fixture, services)
            encrypt = writer._encryptor.encrypt

            async def stale(payload, context):
                envelope = await encrypt(payload, context)
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        update(User)
                        .where(User.id == fixture.users[0])
                        .values(auth_revision=User.auth_revision + 1)
                    )
                return envelope

            monkeypatch.setattr(writer._encryptor, "encrypt", stale)
            with pytest.raises(DBAPIError, match="requires current live authority"):
                await writer.create(fixture.identity(), lease, payload(), stop_intake=True)
            assert await count(fixture) == 0
            async with async_sessionmaker(fixture.engine).begin() as session:
                job = await session.get(AnalysisJob, lease.job_id)
                assert job is not None and job.status == JobStatus.RUNNING

    asyncio.run(run())


@pytest.mark.parametrize("checkpoint", ["missing", "changed_accounting"])
def test_database_stop_cannot_bypass_checkpoint_and_current_ledger_agreement(checkpoint):
    async def run():
        async with database() as fixture, questions(fixture) as services:
            jobs, accounting, lease, writer, _ = await stopping(fixture, services)
            if checkpoint == "changed_accounting":
                await writer.create(fixture.identity(), lease, payload())
                await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            with pytest.raises(DBAPIError, match="requires an agreeing non-candidate checkpoint"):
                async with services.writes.begin() as session:
                    access = await load_question_owner(session, fixture.identity())
                    job = await load_owned_job(session, access, lease.job_id)
                    await stop_intake_in_transaction(session, access, job, lease)
            assert (await jobs.get(fixture.identity(), lease.job_id)).status == JobStatus.RUNNING

    asyncio.run(run())


def test_cancellation_after_stop_audit_flush_rolls_back_both_records(monkeypatch):
    async def run():
        async with database() as fixture, questions(fixture) as services:
            jobs, _, lease, writer, _ = await stopping(fixture, services)
            record = AuditRepository.record

            async def cancelled(repository, action, *args, **kwargs):
                await record(repository, action, *args, **kwargs)
                if action == JobAction.INTAKE_STOPPED:
                    raise asyncio.CancelledError()

            monkeypatch.setattr(AuditRepository, "record", cancelled)
            with pytest.raises(asyncio.CancelledError):
                await writer.create(fixture.identity(), lease, payload(), stop_intake=True)
            assert await count(fixture) == 0
            assert (await jobs.get(fixture.identity(), lease.job_id)).status == JobStatus.RUNNING

    asyncio.run(run())


def test_expiry_after_checkpoint_audit_flush_rolls_back_before_stop(monkeypatch):
    async def run():
        async with database() as fixture, questions(fixture) as services:
            jobs, _, lease, writer, _ = await stopping(
                fixture, services, JobPolicy(job_seconds=5, lease_seconds=2)
            )
            record = AuditRepository.record

            async def delayed(repository, action, *args, **kwargs):
                await record(repository, action, *args, **kwargs)
                if action == OutcomeAction.STORED:
                    await wait_until(fixture, lease.expires_at)

            monkeypatch.setattr(AuditRepository, "record", delayed)
            with pytest.raises(StaleJobLease):
                await writer.create(fixture.identity(), lease, payload(), stop_intake=True)
            assert await count(fixture) == 0
            assert (await jobs.get(fixture.identity(), lease.job_id)).status == JobStatus.RUNNING

    asyncio.run(run())


def test_stop_guard_rechecks_real_clock_after_waiting_for_job_lock(monkeypatch):
    async def run():
        async with database() as fixture, questions(fixture) as services:
            jobs, _, lease, writer, _ = await stopping(
                fixture, services, JobPolicy(job_seconds=5, lease_seconds=2)
            )
            await writer.create(fixture.identity(), lease, payload())
            measured = asyncio.Event()
            clock = job_module.database_clock

            async def signal(session):
                now = await clock(session)
                measured.set()
                return now

            monkeypatch.setattr(job_module, "database_clock", signal)

            async def stop():
                async with services.writes.begin() as session:
                    access = await load_question_owner(session, fixture.identity())
                    job = await load_owned_job(session, access, lease.job_id)
                    await stop_intake_in_transaction(session, access, job, lease)

            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text("SELECT id FROM analysis_jobs WHERE id = :id FOR UPDATE"),
                    {"id": lease.job_id},
                )
                stopping_job = asyncio.create_task(stop())
                await asyncio.wait_for(measured.wait(), timeout=5)
                await session.execute(
                    text(
                        "SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM "
                        "(CAST(:deadline AS timestamptz) - clock_timestamp()))) + 0.1)"
                    ),
                    {"deadline": lease.expires_at},
                )
            with pytest.raises(DBAPIError, match="requires current live authority"):
                await stopping_job
            assert (await jobs.get(fixture.identity(), lease.job_id)).status == JobStatus.RUNNING

    asyncio.run(run())
