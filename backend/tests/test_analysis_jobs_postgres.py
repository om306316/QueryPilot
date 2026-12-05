import asyncio
from dataclasses import replace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.models import AnalysisJob, AuditEvent, Membership, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import (
    JobAction,
    JobLease,
    JobNotClaimable,
    JobPolicy,
    JobReason,
    JobStatus,
    JobUnavailable,
    StaleJobLease,
)
from backend.app.security.authorization import AccessDenied, Permission, VerifiedIdentity
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services import analysis_jobs as job_module
from backend.app.services.analysis_jobs import AnalysisJobControl
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_analysis_questions_postgres import questions
from backend.tests.test_analysis_requests_postgres import PAYLOAD, deferred_audit_failure, registry

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


async def control(fixture, services, policy=None):
    async with async_sessionmaker(fixture.engine).begin() as session:
        await session.execute(
            text(f"GRANT SELECT, INSERT, UPDATE ON analysis_jobs TO {fixture.quoted_role}")
        )
    return AnalysisJobControl(services.writes, policy)


async def request(fixture, services):
    requests = await registry(fixture, services.writes)
    question = await services.writer.create(fixture.identity(), PAYLOAD)
    return await requests.register(fixture.identity(), question.id)


async def wait_until(fixture, instant):
    async with async_sessionmaker(fixture.engine).begin() as session:
        await session.execute(
            text(
                "SELECT pg_sleep(GREATEST(0, EXTRACT(EPOCH FROM "
                "(CAST(:instant AS timestamptz) - clock_timestamp()))) + 0.02)"
            ),
            {"instant": instant},
        )


def test_concurrent_enqueue_and_claim_have_one_winner_and_one_audit_per_transition() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            first, second = await asyncio.gather(
                jobs.enqueue(fixture.identity(), parent.id),
                jobs.enqueue(fixture.identity(), parent.id),
            )
            assert first == second and first.revision == 1
            outcomes = await asyncio.gather(
                jobs.claim(fixture.identity(), first.id),
                jobs.claim(fixture.identity(), first.id),
                return_exceptions=True,
            )
            assert sum(isinstance(item, JobLease) for item in outcomes) == 1
            assert sum(isinstance(item, JobNotClaimable) for item in outcomes) == 1
            lease = next(item for item in outcomes if isinstance(item, JobLease))
            assert str(lease.token) not in repr(lease)
            snapshot = await jobs.get(fixture.identity(), first.id)
            assert snapshot.status == JobStatus.RUNNING and snapshot.revision == 2
            assert snapshot.finished_at is None and services.unwrapper.calls == 0
            async with async_sessionmaker(fixture.engine).begin() as session:
                actions = list(
                    await session.scalars(
                        select(AuditEvent.action)
                        .where(
                            AuditEvent.resource_id == first.id,
                            AuditEvent.action.in_([JobAction.QUEUED, JobAction.CLAIMED]),
                        )
                        .order_by(AuditEvent.created_at)
                    )
                )
                assert actions == [JobAction.QUEUED, JobAction.CLAIMED]

    asyncio.run(run())


def test_queued_cancel_is_terminal_and_idempotent() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            await jobs.enqueue(fixture.identity(), parent.id)
            cancelled = await jobs.cancel(fixture.identity(), parent.id)
            assert cancelled.status == JobStatus.CANCELLED
            assert cancelled.reason == JobReason.OWNER_CANCELLED
            assert cancelled.revision == 2 and cancelled.lease_expires_at is None
            assert await jobs.cancel(fixture.identity(), parent.id) == cancelled
            with pytest.raises(JobNotClaimable):
                await jobs.claim(fixture.identity(), parent.id)

    asyncio.run(run())


def test_active_cancel_requires_lease_acknowledgement_and_wrong_token_cannot_finalize() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            await jobs.enqueue(fixture.identity(), parent.id)
            lease = await jobs.claim(fixture.identity(), parent.id)
            with pytest.raises(StaleJobLease):
                await jobs.acknowledge_cancel(fixture.identity(), lease)
            pending = await jobs.cancel(fixture.identity(), parent.id)
            assert pending.status == JobStatus.CANCEL_REQUESTED and pending.finished_at is None
            assert await jobs.cancel(fixture.identity(), parent.id) == pending
            with pytest.raises(StaleJobLease):
                await jobs.acknowledge_cancel(fixture.identity(), replace(lease, token=uuid4()))
            done = await jobs.acknowledge_cancel(fixture.identity(), lease)
            assert done.status == JobStatus.CANCELLED and done.revision == 4
            with pytest.raises(StaleJobLease):
                await jobs.fail(fixture.identity(), lease)

    asyncio.run(run())


@pytest.mark.parametrize(
    ("cancel_first", "entrypoint"),
    [(False, "fail"), (False, "claim"), (True, "reconcile")],
)
def test_expired_running_lease_is_uncertain_and_never_automatically_reclaimed(
    cancel_first: bool, entrypoint: str
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services, JobPolicy(job_seconds=5, lease_seconds=1))
            parent = await request(fixture, services)
            await jobs.enqueue(fixture.identity(), parent.id)
            lease = await jobs.claim(fixture.identity(), parent.id)
            if cancel_first:
                await jobs.cancel(fixture.identity(), parent.id)
            await wait_until(fixture, lease.expires_at)
            if entrypoint == "claim":
                with pytest.raises(JobNotClaimable):
                    await jobs.claim(fixture.identity(), parent.id)
            elif entrypoint == "reconcile":
                await jobs.reconcile(fixture.identity(), parent.id)
            with pytest.raises(StaleJobLease):
                await jobs.fail(
                    fixture.identity(),
                    replace(lease, expires_at=lease.expires_at + job_module.timedelta(days=1)),
                )
            uncertain = await jobs.get(fixture.identity(), parent.id)
            assert uncertain.status == JobStatus.UNCERTAIN
            assert uncertain.reason == JobReason.LEASE_EXPIRED
            assert uncertain.finished_at is not None
            assert await jobs.reconcile(fixture.identity(), parent.id) == uncertain
            assert await jobs.cancel(fixture.identity(), parent.id) == uncertain
            with pytest.raises(JobNotClaimable):
                await jobs.claim(fixture.identity(), parent.id)

    asyncio.run(run())


def test_never_claimed_job_expires_without_manufacturing_an_execution_attempt() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services, JobPolicy(job_seconds=5, lease_seconds=1))
            parent = await request(fixture, services)
            queued = await jobs.enqueue(fixture.identity(), parent.id)
            await wait_until(fixture, queued.deadline_at)
            with pytest.raises(JobNotClaimable):
                await jobs.claim(fixture.identity(), parent.id)
            expired = await jobs.get(fixture.identity(), parent.id)
            assert expired.status == JobStatus.EXPIRED
            assert expired.reason == JobReason.JOB_DEADLINE
            assert expired.lease_expires_at is None and expired.revision == 2

    asyncio.run(run())


def test_lease_is_clipped_to_database_job_deadline_and_failure_does_not_allow_retry() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services, JobPolicy(job_seconds=5, lease_seconds=5))
            parent = await request(fixture, services)
            queued = await jobs.enqueue(fixture.identity(), parent.id)
            lease = await jobs.claim(fixture.identity(), parent.id)
            assert lease.expires_at == queued.deadline_at
            failed = await jobs.fail(fixture.identity(), lease)
            assert failed.status == JobStatus.FAILED and failed.reason == JobReason.WORKER_FAILURE
            assert failed.revision == 3
            with pytest.raises(JobNotClaimable):
                await jobs.claim(fixture.identity(), parent.id)

    asyncio.run(run())


def test_racing_cancel_request_cannot_overwrite_a_terminal_worker_failure() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            await jobs.enqueue(fixture.identity(), parent.id)
            lease = await jobs.claim(fixture.identity(), parent.id)
            cancelled, failed = await asyncio.gather(
                jobs.cancel(fixture.identity(), parent.id),
                jobs.fail(fixture.identity(), lease),
            )
            assert cancelled.status in (JobStatus.CANCEL_REQUESTED, JobStatus.FAILED)
            assert failed.status == JobStatus.FAILED
            assert await jobs.get(fixture.identity(), parent.id) == failed
            assert await jobs.cancel(fixture.identity(), parent.id) == failed

    asyncio.run(run())


def test_revision_compare_and_swap_rejects_an_out_of_band_state_write(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            await jobs.enqueue(fixture.identity(), parent.id)
            lease = await jobs.claim(fixture.identity(), parent.id)
            clock = job_module.database_clock
            raced = False

            async def racing_clock(session):
                nonlocal raced
                now = await clock(session)
                if not raced:
                    raced = True
                    async with async_sessionmaker(fixture.engine).begin() as other:
                        await other.execute(
                            update(AnalysisJob)
                            .where(AnalysisJob.id == parent.id)
                            .values(
                                status=JobStatus.CANCEL_REQUESTED,
                                revision=AnalysisJob.revision + 1,
                            )
                        )
                return now

            monkeypatch.setattr(job_module, "database_clock", racing_clock)
            with pytest.raises(StaleJobLease):
                await jobs.fail(fixture.identity(), lease)
            current = await jobs.get(fixture.identity(), parent.id)
            assert raced and current.status == JobStatus.CANCEL_REQUESTED
            assert current.revision == 3
            assert (
                await jobs.acknowledge_cancel(fixture.identity(), lease)
            ).status == JobStatus.CANCELLED

    asyncio.run(run())


@pytest.mark.parametrize("changed", ["user_revision", "membership_revision"])
def test_old_request_snapshots_cannot_be_queued_or_claimed_but_owner_can_cancel(
    changed: str,
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            await jobs.enqueue(fixture.identity(), parent.id)
            identity = fixture.identity()
            async with async_sessionmaker(fixture.engine).begin() as session:
                if changed == "user_revision":
                    await session.execute(
                        update(User).where(User.id == fixture.users[0]).values(auth_revision=2)
                    )
                    identity = replace(identity, auth_revision=2)
                else:
                    await session.execute(
                        update(Membership)
                        .where(Membership.id == fixture.memberships[0])
                        .values(revision=2)
                    )
            with pytest.raises(AccessDenied):
                await jobs.enqueue(identity, parent.id)
            with pytest.raises(AccessDenied):
                await jobs.claim(identity, parent.id)
            assert (await jobs.cancel(identity, parent.id)).status == JobStatus.CANCELLED

    asyncio.run(run())


def test_foreign_tenant_same_organization_admin_and_api_key_cannot_control_a_job() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            await jobs.enqueue(fixture.identity(), parent.id)
            lease = await jobs.claim(fixture.identity(), parent.id)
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
                replace(
                    fixture.identity(),
                    credential_permissions=frozenset({Permission.READ_ORGANIZATION}),
                    credential_id=uuid4(),
                    credential_revision=1,
                ),
            ):
                for operation in (jobs.enqueue, jobs.get, jobs.claim, jobs.cancel, jobs.reconcile):
                    with pytest.raises(AccessDenied):
                        await operation(identity, parent.id)
                with pytest.raises(AccessDenied):
                    await jobs.fail(identity, lease)
            with pytest.raises(JobUnavailable):
                await jobs.get(fixture.identity(), uuid4())

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["enqueue", "claim", "cancel", "fail"])
def test_audit_failure_rolls_back_every_state_change(
    operation: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            before = None
            lease = None
            if operation != "enqueue":
                before = await jobs.enqueue(fixture.identity(), parent.id)
            if operation == "fail":
                lease = await jobs.claim(fixture.identity(), parent.id)
                before = await jobs.get(fixture.identity(), parent.id)
            with monkeypatch.context() as patch:
                patch.setattr(
                    AuditRepository, "record", AsyncMock(side_effect=RuntimeError("test-audit"))
                )
                with pytest.raises(RuntimeError, match="test-audit"):
                    if lease is not None:
                        await jobs.fail(fixture.identity(), lease)
                    else:
                        await getattr(jobs, operation)(fixture.identity(), parent.id)
            if before is None:
                with pytest.raises(JobUnavailable):
                    await jobs.get(fixture.identity(), parent.id)
            else:
                assert await jobs.get(fixture.identity(), parent.id) == before

    asyncio.run(run())


@pytest.mark.parametrize(
    ("operation", "action"),
    [
        ("enqueue", JobAction.QUEUED),
        ("claim", JobAction.CLAIMED),
        ("cancel", JobAction.CANCEL_REQUESTED),
        ("fail", JobAction.FAILED),
    ],
)
def test_deferred_audit_failure_prevents_committed_state_or_lease_return(
    operation: str, action: JobAction
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            before = None
            lease = None
            if operation != "enqueue":
                before = await jobs.enqueue(fixture.identity(), parent.id)
            if operation in ("cancel", "fail"):
                lease = await jobs.claim(fixture.identity(), parent.id)
                before = await jobs.get(fixture.identity(), parent.id)
            async with deferred_audit_failure(fixture, action):
                with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                    if operation == "fail":
                        assert lease is not None
                        await jobs.fail(fixture.identity(), lease)
                    else:
                        await getattr(jobs, operation)(fixture.identity(), parent.id)
            if before is None:
                with pytest.raises(JobUnavailable):
                    await jobs.get(fixture.identity(), parent.id)
            else:
                assert await jobs.get(fixture.identity(), parent.id) == before

    asyncio.run(run())


def test_job_rls_requires_owner_and_tenant_and_transaction_context_does_not_leak() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            await jobs.enqueue(fixture.identity(), parent.id)
            async with services.writes.begin() as session:
                assert (
                    await session.scalar(
                        text(
                            "SELECT relrowsecurity AND relforcerowsecurity FROM pg_class "
                            "WHERE oid = 'analysis_jobs'::regclass"
                        )
                    )
                    is True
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
                        await session.scalar(select(func.count()).select_from(AnalysisJob))
                        == expected
                    )
            assert len(set(pids)) == 1

    asyncio.run(run())


@pytest.mark.parametrize(
    ("changed", "message"),
    [
        ("owner", "fk_job_same_request_owner"),
        ("initial_state", "must begin queued"),
        ("context", "row-level security"),
        ("deadline", "ck_analysis_job_deadline"),
    ],
)
def test_job_insert_cannot_forge_parent_owner_initial_state_context_or_deadline(
    changed: str, message: str
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            await jobs.enqueue(fixture.identity(), parent.id)
            other_parent = await request(fixture, services)
            async with async_sessionmaker(fixture.engine).begin() as session:
                row = await session.get(AnalysisJob, parent.id)
                assert row is not None
                values = {
                    column.name: getattr(row, column.name)
                    for column in AnalysisJob.__table__.columns
                }
            values["id"] = other_parent.id
            if changed == "owner":
                values["organization_id"] = fixture.organizations[1]
                values["creator_membership_id"] = fixture.memberships[1]
            elif changed == "initial_state":
                values["status"] = JobStatus.RUNNING
            elif changed == "deadline":
                values["deadline_at"] += job_module.timedelta(seconds=1)
            with pytest.raises(DBAPIError, match=message):
                async with services.writes.begin() as session:
                    if changed != "context":
                        await set_tenant_context(session, values["organization_id"])
                        await session.execute(
                            text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                            {"owner": str(values["creator_membership_id"])},
                        )
                    session.add(AnalysisJob(**values))

    asyncio.run(run())


@pytest.mark.parametrize(
    "statement",
    [
        "DELETE FROM analysis_jobs WHERE false",
        "TRUNCATE analysis_jobs, model_attempts, model_attempt_observations, intake_checkpoints, "
        "model_issued_effects, model_key_resolutions, metric_plan_records, query_reservations, "
        "source_probe_issued_effects, source_probe_credential_resolutions, "
        "source_probe_estimate_records, source_probe_driver_observations, "
        "source_cost_authorizations, source_select_issued_effects, "
        "source_select_credential_resolutions, source_result_records",
    ],
)
def test_job_remove_statement_guards_are_reached_with_test_privileges(statement: str) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            await jobs.enqueue(fixture.identity(), parent.id)
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text(f"GRANT DELETE, TRUNCATE ON analysis_jobs TO {fixture.quoted_role}")
                )
                await session.execute(
                    text(
                        "GRANT TRUNCATE ON model_attempts, model_attempt_observations, "
                        "intake_checkpoints, model_issued_effects, model_key_resolutions, "
                        "metric_plan_records, query_reservations, source_probe_issued_effects, "
                        "source_probe_credential_resolutions, source_probe_estimate_records, "
                        "source_probe_driver_observations, source_cost_authorizations, "
                        "source_select_issued_effects, source_select_credential_resolutions, "
                        "source_result_records "
                        f"TO {fixture.quoted_role}"
                    )
                )
            with pytest.raises(DBAPIError, match="analysis jobs cannot be removed"):
                async with services.writes.begin() as session:
                    await session.execute(text(statement))

    asyncio.run(run())


@pytest.mark.parametrize(
    ("assignment", "message", "claimed"),
    [
        ("deadline_at = deadline_at + interval '1 second'", "deadline are immutable", False),
        ("revision = revision", "revision must advance once", False),
        ("revision = revision + 1, status = 'queued'", "transition is forbidden", True),
        (
            "revision = revision + 1, lease_token = '00000000-0000-0000-0000-000000000001'",
            "lease cannot be replaced",
            True,
        ),
    ],
)
def test_database_rejects_metadata_revision_transition_and_lease_rewrites(
    assignment: str, message: str, claimed: bool
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            await jobs.enqueue(fixture.identity(), parent.id)
            if claimed:
                await jobs.claim(fixture.identity(), parent.id)
            with pytest.raises(DBAPIError, match=message):
                async with services.writes.begin() as session:
                    await set_tenant_context(session, fixture.organizations[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                        {"owner": str(fixture.memberships[0])},
                    )
                    await session.execute(
                        text(f"UPDATE analysis_jobs SET {assignment} WHERE id = :id"),
                        {"id": parent.id},
                    )

    asyncio.run(run())


def test_terminal_reason_cannot_exploit_sql_null_check_semantics() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs = await control(fixture, services)
            parent = await request(fixture, services)
            await jobs.enqueue(fixture.identity(), parent.id)
            await jobs.claim(fixture.identity(), parent.id)
            with pytest.raises(IntegrityError, match="ck_analysis_job_reason_pair"):
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        update(AnalysisJob)
                        .where(AnalysisJob.id == parent.id)
                        .values(
                            status=JobStatus.FAILED,
                            revision=AnalysisJob.revision + 1,
                            finished_at=func.clock_timestamp(),
                            reason=None,
                        )
                    )

    asyncio.run(run())
