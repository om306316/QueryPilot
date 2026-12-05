import asyncio
from dataclasses import replace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.providers.contracts import ProviderFailureCode
from ai_engine.providers.settings import ProviderKind
from backend.app.models import (
    AnalysisJob,
    AuditEvent,
    Membership,
    ModelAttempt,
    ModelAttemptObservation,
    User,
)
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobPolicy, JobStatus, StaleJobLease
from backend.app.security.authorization import AccessDenied, Permission, VerifiedIdentity
from backend.app.security.model_attempts import (
    ModelAccountingConflict,
    ModelAttemptAction,
    ModelAttemptSpec,
    ModelBudgetBlocked,
    ModelBudgetReason,
    ModelObservation,
)
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services import model_attempts as attempt_module
from backend.app.services.model_attempts import ModelAttemptLedger
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_analysis_jobs_postgres import control, request, wait_until
from backend.tests.test_analysis_questions_postgres import questions
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)

SPEC = ModelAttemptSpec(
    provider=ProviderKind.OPENAI, model_reference="synthetic-model", requested_output_tokens=128
)


async def ledger(fixture, services, policy=None):
    jobs = await control(fixture, services, policy)
    parent = await request(fixture, services)
    await jobs.enqueue(fixture.identity(), parent.id)
    lease = await jobs.claim(fixture.identity(), parent.id)
    async with async_sessionmaker(fixture.engine).begin() as session:
        await session.execute(
            text(
                "GRANT SELECT, INSERT ON model_attempts, model_attempt_observations "
                f"TO {fixture.quoted_role}"
            )
        )
    return jobs, ModelAttemptLedger(services.writes), lease


def test_idempotent_reservations_preserve_failed_usage_and_enforce_call_cap() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease = await ledger(fixture, services)
            first_id = uuid4()
            first = await accounting.reserve(fixture.identity(), lease, first_id, SPEC)
            assert await accounting.reserve(fixture.identity(), lease, first_id, SPEC) == first
            assert first.number == 1
            pending = await accounting.usage(fixture.identity(), lease.job_id)
            assert pending.reserved_calls == 1 and not pending.fully_observed
            assert pending.known_input_tokens == pending.known_output_tokens == 0
            with pytest.raises(ModelBudgetBlocked) as blocked:
                await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            assert blocked.value.reason == ModelBudgetReason.USAGE_UNKNOWN
            observed = ModelObservation(outcome="succeeded", input_tokens=5, output_tokens=2)
            receipt = await accounting.observe(fixture.identity(), lease, first.id, observed)
            assert (
                await accounting.observe(fixture.identity(), lease, first.id, observed) == receipt
            )
            second = await accounting.reserve(
                fixture.identity(),
                lease,
                uuid4(),
                SPEC.model_copy(update={"provider": ProviderKind.AZURE_OPENAI}),
            )
            assert second.number == 2
            await accounting.observe(
                fixture.identity(),
                lease,
                second.id,
                ModelObservation(
                    outcome="failed",
                    failure_code=ProviderFailureCode.REFUSED,
                    input_tokens=7,
                    output_tokens=3,
                ),
            )
            usage = await accounting.usage(fixture.identity(), lease.job_id)
            assert usage.fully_observed and usage.reserved_calls == 2
            assert (usage.known_input_tokens, usage.known_output_tokens) == (12, 5)
            with pytest.raises(ModelBudgetBlocked) as blocked:
                await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            assert blocked.value.reason == ModelBudgetReason.CALL_LIMIT
            assert services.unwrapper.calls == 0
            async with async_sessionmaker(fixture.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(AuditEvent)
                        .where(
                            AuditEvent.resource_id == first.id,
                            AuditEvent.action.in_(
                                [ModelAttemptAction.RESERVED, ModelAttemptAction.OBSERVED]
                            ),
                        )
                    )
                    == 2
                )

    asyncio.run(run())


@pytest.mark.parametrize("spent", [9, 10, 11])
def test_exact_reported_token_threshold_and_overshoot_are_preserved(spent: int) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease = await ledger(
                fixture, services, JobPolicy(max_reported_tokens=10)
            )
            first = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            await accounting.observe(
                fixture.identity(),
                lease,
                first.id,
                ModelObservation(outcome="succeeded", input_tokens=spent, output_tokens=0),
            )
            assert (
                await accounting.usage(fixture.identity(), lease.job_id)
            ).known_input_tokens == spent
            if spent < 10:
                assert (
                    await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
                ).number == 2
            else:
                with pytest.raises(ModelBudgetBlocked) as blocked:
                    await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
                assert blocked.value.reason == ModelBudgetReason.TOKEN_LIMIT

    asyncio.run(run())


@pytest.mark.parametrize("outcome", ["failed", "cancelled"])
def test_unknown_usage_can_settle_once_without_rewriting_history_or_job_state(outcome: str) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs, accounting, lease = await ledger(fixture, services)
            first = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            observation = ModelObservation.model_validate(
                {
                    "outcome": outcome,
                    "failure_code": ProviderFailureCode.TIMEOUT if outcome == "failed" else None,
                }
            )
            old_id = await accounting.observe(fixture.identity(), lease, first.id, observation)
            assert not (await accounting.usage(fixture.identity(), lease.job_id)).fully_observed
            with pytest.raises(ModelBudgetBlocked):
                await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            if outcome == "failed":
                terminal = await jobs.fail(fixture.identity(), lease)
            else:
                await jobs.cancel(fixture.identity(), lease.job_id)
                terminal = await jobs.acknowledge_cancel(fixture.identity(), lease)
            known = observation.model_copy(update={"input_tokens": 5, "output_tokens": 1})
            new_id = await accounting.observe(fixture.identity(), lease, first.id, known)
            assert new_id != old_id
            assert await accounting.observe(fixture.identity(), lease, first.id, known) == new_id
            usage = await accounting.usage(fixture.identity(), lease.job_id)
            assert usage.fully_observed and (
                usage.known_input_tokens,
                usage.known_output_tokens,
            ) == (5, 1)
            assert await jobs.get(fixture.identity(), lease.job_id) == terminal
            with pytest.raises(ModelAccountingConflict):
                await accounting.observe(
                    fixture.identity(),
                    lease,
                    first.id,
                    known.model_copy(update={"input_tokens": 4}),
                )
            with pytest.raises(StaleJobLease):
                await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            async with async_sessionmaker(fixture.engine).begin() as session:
                rows = list(
                    await session.scalars(
                        select(ModelAttemptObservation)
                        .where(ModelAttemptObservation.attempt_id == first.id)
                        .order_by(ModelAttemptObservation.slot)
                    )
                )
                assert len(rows) == 2 and rows[0].input_tokens is None
                assert rows[1].input_tokens == 5

    asyncio.run(run())


def test_concurrent_pending_reservations_have_one_winner() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease = await ledger(fixture, services)
            results = await asyncio.gather(
                accounting.reserve(fixture.identity(), lease, uuid4(), SPEC),
                accounting.reserve(fixture.identity(), lease, uuid4(), SPEC),
                return_exceptions=True,
            )
            assert sum(isinstance(value, ModelBudgetBlocked) for value in results) == 1
            usage = await accounting.usage(fixture.identity(), lease.job_id)
            assert usage.reserved_calls == 1 and not usage.fully_observed

    asyncio.run(run())


def test_expired_fence_cannot_reserve_but_late_usage_can_be_accounted() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs, accounting, lease = await ledger(
                fixture, services, JobPolicy(job_seconds=5, lease_seconds=1)
            )
            first = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            await wait_until(fixture, lease.expires_at)
            uncertain = await jobs.reconcile(fixture.identity(), lease.job_id)
            assert uncertain.status == JobStatus.UNCERTAIN
            with pytest.raises(StaleJobLease):
                await accounting.reserve(
                    fixture.identity(),
                    replace(lease, expires_at=lease.expires_at.replace(year=2027)),
                    uuid4(),
                    SPEC,
                )
            known = ModelObservation(outcome="succeeded", input_tokens=10, output_tokens=1)
            with pytest.raises(StaleJobLease):
                await accounting.observe(
                    fixture.identity(), replace(lease, token=uuid4()), first.id, known
                )
            await accounting.observe(fixture.identity(), lease, first.id, known)
            assert (await accounting.usage(fixture.identity(), lease.job_id)).fully_observed
            assert await jobs.get(fixture.identity(), lease.job_id) == uncertain

    asyncio.run(run())


def test_cancel_request_stops_new_reservations_without_erasing_accounting() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            jobs, accounting, lease = await ledger(fixture, services)
            first = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            await accounting.observe(
                fixture.identity(),
                lease,
                first.id,
                ModelObservation(outcome="succeeded", input_tokens=1, output_tokens=1),
            )
            await jobs.cancel(fixture.identity(), lease.job_id)
            with pytest.raises(StaleJobLease):
                await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            with pytest.raises(StaleJobLease):
                await accounting.reserve(fixture.identity(), lease, first.id, SPEC)
            assert (await accounting.usage(fixture.identity(), lease.job_id)).reserved_calls == 1

    asyncio.run(run())


@pytest.mark.parametrize("changed", ["user_revision", "membership_revision"])
def test_reservation_replay_does_not_renew_stale_request_authorization(changed: str) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease = await ledger(fixture, services)
            first = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            identity = fixture.identity()
            async with async_sessionmaker(fixture.engine).begin() as session:
                if changed == "user_revision":
                    await session.execute(
                        update(User).where(User.id == identity.user_id).values(auth_revision=2)
                    )
                    identity = replace(identity, auth_revision=2)
                else:
                    await session.execute(
                        update(Membership)
                        .where(Membership.id == fixture.memberships[0])
                        .values(revision=2)
                    )
            with pytest.raises(AccessDenied):
                await accounting.reserve(identity, lease, first.id, SPEC)
            assert (await accounting.usage(identity, lease.job_id)).reserved_calls == 1

    asyncio.run(run())


def test_foreign_tenant_same_organization_admin_and_api_key_cannot_read_or_record_usage() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease = await ledger(fixture, services)
            first = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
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
                with pytest.raises(AccessDenied):
                    await accounting.usage(identity, lease.job_id)
                with pytest.raises(AccessDenied):
                    await accounting.reserve(identity, lease, uuid4(), SPEC)
                with pytest.raises(AccessDenied):
                    await accounting.observe(
                        identity, lease, first.id, ModelObservation(outcome="cancelled")
                    )

    asyncio.run(run())


def test_changed_reservation_target_or_contradictory_usage_cannot_rewrite_accounting() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease = await ledger(fixture, services)
            first = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            with pytest.raises(ModelAccountingConflict):
                await accounting.reserve(
                    fixture.identity(),
                    lease,
                    first.id,
                    SPEC.model_copy(update={"model_reference": "other-model"}),
                )
            with pytest.raises(ModelAccountingConflict):
                await accounting.observe(
                    fixture.identity(),
                    lease,
                    first.id,
                    ModelObservation(outcome="succeeded", input_tokens=1, output_tokens=129),
                )
            assert not (await accounting.usage(fixture.identity(), lease.job_id)).fully_observed

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["reserve", "observe"])
@pytest.mark.parametrize("deferred", [False, True])
def test_accounting_audit_failures_roll_back_reservations_or_observations(
    operation: str, deferred: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease = await ledger(fixture, services)
            attempt_id = uuid4()
            if operation == "observe":
                await accounting.reserve(fixture.identity(), lease, attempt_id, SPEC)

            async def perform():
                if operation == "reserve":
                    await accounting.reserve(fixture.identity(), lease, attempt_id, SPEC)
                else:
                    await accounting.observe(
                        fixture.identity(),
                        lease,
                        attempt_id,
                        ModelObservation(outcome="succeeded", input_tokens=1, output_tokens=1),
                    )

            if deferred:
                action = (
                    ModelAttemptAction.RESERVED
                    if operation == "reserve"
                    else ModelAttemptAction.OBSERVED
                )
                async with deferred_audit_failure(fixture, action):
                    with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                        await perform()
            else:
                with monkeypatch.context() as patch:
                    patch.setattr(
                        AuditRepository, "record", AsyncMock(side_effect=RuntimeError("test-audit"))
                    )
                    with pytest.raises(RuntimeError, match="test-audit"):
                        await perform()
            usage = await accounting.usage(fixture.identity(), lease.job_id)
            assert usage.reserved_calls == (0 if operation == "reserve" else 1)
            assert usage.known_input_tokens == usage.known_output_tokens == 0
            assert usage.fully_observed is (operation == "reserve")

    asyncio.run(run())


@pytest.mark.parametrize("table", ["model_attempts", "model_attempt_observations"])
@pytest.mark.parametrize("operation", ["UPDATE", "DELETE", "TRUNCATE"])
def test_accounting_statement_immutability_is_reached_with_test_privileges(
    table: str, operation: str
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease = await ledger(fixture, services)
            first = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            await accounting.observe(
                fixture.identity(),
                lease,
                first.id,
                ModelObservation(outcome="succeeded", input_tokens=1, output_tokens=1),
            )
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE, DELETE, TRUNCATE ON model_attempts, "
                        "model_attempt_observations "
                        f"TO {fixture.quoted_role}"
                    )
                )
                await session.execute(
                    text(
                        "GRANT TRUNCATE ON model_issued_effects, model_key_resolutions "
                        f"TO {fixture.quoted_role}"
                    )
                )
            if operation == "UPDATE":
                statement = f"UPDATE {table} SET id = id WHERE false"
            elif operation == "DELETE":
                statement = f"DELETE FROM {table} WHERE false"
            else:
                statement = (
                    "TRUNCATE model_attempts, model_attempt_observations, "
                    "model_issued_effects, model_key_resolutions"
                    if table == "model_attempts"
                    else f"TRUNCATE {table}"
                )
            with pytest.raises(DBAPIError, match="model accounting records are immutable"):
                async with services.writes.begin() as session:
                    await session.execute(text(statement))

    asyncio.run(run())


def test_database_reservation_guard_blocks_unknown_prior_usage_and_budget_rewrites() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease = await ledger(fixture, services)
            first = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            async with async_sessionmaker(fixture.engine).begin() as session:
                row = await session.get(ModelAttempt, first.id)
                assert row is not None
                values = {
                    column.name: getattr(row, column.name)
                    for column in ModelAttempt.__table__.columns
                }
            with pytest.raises(DBAPIError, match="prior usage is unknown"):
                async with services.writes.begin() as session:
                    await set_tenant_context(session, fixture.organizations[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                        {"owner": str(fixture.memberships[0])},
                    )
                    session.add(ModelAttempt(**(values | {"id": uuid4(), "number": 2})))
            with pytest.raises(DBAPIError, match="model budgets are immutable"):
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        update(AnalysisJob)
                        .where(AnalysisJob.id == lease.job_id)
                        .values(
                            status=JobStatus.CANCEL_REQUESTED,
                            revision=AnalysisJob.revision + 1,
                            max_model_calls=1,
                        )
                    )

    asyncio.run(run())


def test_accounting_owner_rls_is_forced_and_context_does_not_leak_on_pool_reuse() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease = await ledger(fixture, services)
            first = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            await accounting.observe(
                fixture.identity(),
                lease,
                first.id,
                ModelObservation(outcome="succeeded", input_tokens=1, output_tokens=1),
            )
            async with services.writes.begin() as session:
                assert (
                    await session.scalar(
                        text(
                            "SELECT count(*) FROM pg_class WHERE oid IN "
                            "('model_attempts'::regclass, 'model_attempt_observations'::regclass) "
                            "AND relrowsecurity AND relforcerowsecurity"
                        )
                    )
                    == 2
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
                    if organization is not None:
                        await set_tenant_context(session, organization)
                    if owner is not None:
                        await session.execute(
                            text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                            {"owner": str(owner)},
                        )
                    for model in (ModelAttempt, ModelAttemptObservation):
                        assert (
                            await session.scalar(select(func.count()).select_from(model))
                            == expected
                        )
            assert len(set(pids)) == 1

    asyncio.run(run())


def test_database_checks_real_lease_expiry_after_a_stale_clock_read(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease = await ledger(
                fixture, services, JobPolicy(job_seconds=5, lease_seconds=2)
            )
            clock = attempt_module.database_clock

            async def delayed_clock(session):
                now = await clock(session)
                await wait_until(fixture, lease.expires_at)
                return now

            monkeypatch.setattr(attempt_module, "database_clock", delayed_clock)
            with pytest.raises(DBAPIError, match="requires a live running lease"):
                await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            assert (await accounting.usage(fixture.identity(), lease.job_id)).reserved_calls == 0

    asyncio.run(run())


def test_database_observation_history_cannot_replace_already_known_usage() -> None:
    async def run() -> None:
        async with database() as fixture, questions(fixture) as services:
            _, accounting, lease = await ledger(fixture, services)
            first = await accounting.reserve(fixture.identity(), lease, uuid4(), SPEC)
            observed_id = await accounting.observe(
                fixture.identity(),
                lease,
                first.id,
                ModelObservation(outcome="succeeded", input_tokens=1, output_tokens=1),
            )
            async with async_sessionmaker(fixture.engine).begin() as session:
                row = await session.get(ModelAttemptObservation, observed_id)
                assert row is not None
                values = {
                    column.name: getattr(row, column.name)
                    for column in ModelAttemptObservation.__table__.columns
                }
            with pytest.raises(DBAPIError, match="history cannot be replaced"):
                async with services.writes.begin() as session:
                    await set_tenant_context(session, fixture.organizations[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                        {"owner": str(fixture.memberships[0])},
                    )
                    session.add(
                        ModelAttemptObservation(
                            **(values | {"id": uuid4(), "slot": 2, "input_tokens": 0})
                        )
                    )

    asyncio.run(run())
