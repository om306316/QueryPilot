import asyncio
from contextlib import asynccontextmanager
from datetime import timedelta

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.models import SourceCostAuthorization, SourceSelectIssuedEffect
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.source_probe_effects import SourceProbeAction
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services import source_select_effects
from backend.app.services.source_select_effects import (
    SourceSelectAlreadyIssued,
    SourceSelectEffectLedger,
)
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_source_cost_authorizations_postgres import authorizations

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


@asynccontextmanager
async def select_ledger(monkeypatch, *, approved=True, cost=1):
    async with authorizations(monkeypatch, cost) as (fixture, writer, expected, decrypt):
        f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
        if approved:
            await writer.authorize(
                f.identity(), lease, reservation.id, **expected, review_approved=cost > 10000
            )
        async with inputs.reads.begin() as session:
            role = await session.scalar(text("SELECT current_user"))
        quoted = f.engine.dialect.identifier_preparer.quote(role)
        async with async_sessionmaker(f.engine).begin() as session:
            await session.execute(
                text(f"GRANT SELECT,INSERT ON source_select_issued_effects TO {quoted}")
            )
        ledger = SourceSelectEffectLedger(
            inputs.reads,
            writer._costs,
            writer._costs._estimates._plans,
            writer._costs._estimates._mappings,
        )
        yield fixture, ledger, decrypt


async def count(f, probe_id):
    async with async_sessionmaker(f.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(SourceSelectIssuedEffect)
            .where(SourceSelectIssuedEffect.id == probe_id)
        )


@pytest.mark.parametrize("cost", [1, 15000])
def test_select_issuance_is_unique_unknown_exact_and_never_dispatches(monkeypatch, cost):
    async def run():
        async with select_ledger(monkeypatch, cost=cost) as (fixture, ledger, decrypt):
            f, _, jobs, lease, _, _, reservation, driver, transports, probe = fixture
            credential_unwraps = driver._credentials._decryptor._unwrapper.calls
            result = await ledger.mark_issued(f.identity(), lease, reservation.id)
            assert result.status == "issued_unknown" and result.kind == "select"
            assert await count(f, reservation.id) == 1
            assert len(transports) == probe.await_count == 1
            assert driver._credentials._decryptor._unwrapper.calls == credential_unwraps
            assert (await jobs.get(f.identity(), lease.job_id)).status == "running"
            plan = await ledger._plans.read(f.identity(), lease)
            async with async_sessionmaker(f.engine).begin() as session:
                stored = await session.get(SourceSelectIssuedEffect, result.id)
                cost_row = await session.get(SourceCostAuthorization, result.id)
                assert stored.row_limit == plan.queries[0].row_limit
                assert stored.sql_sha256 == plan.queries[0].sql_sha256
                assert 0 < (stored.expires_at - stored.created_at).total_seconds() <= 10
                assert stored.expires_at <= cost_row.expires_at
            calls = decrypt.await_count
            with pytest.raises(SourceSelectAlreadyIssued):
                await ledger.mark_issued(f.identity(), lease, reservation.id)
            assert decrypt.await_count == calls

    asyncio.run(run())


@pytest.mark.parametrize("change", ["foreign", "cancel", "mapping", "unapproved", "expired"])
def test_select_issuance_requires_current_approved_cost_before_unwrap(monkeypatch, change):
    async def run():
        async with select_ledger(monkeypatch, approved=change != "unapproved") as (
            fixture,
            ledger,
            decrypt,
        ):
            f, _, jobs, lease, mapping, revoker, reservation, _, _, _ = fixture
            identity = f.identity()
            if change == "foreign":
                identity = f.identity(1)
            elif change == "cancel":
                await jobs.cancel(identity, lease.job_id)
            elif change == "mapping":
                await revoker.revoke(identity, mapping.id)
            elif change == "expired":
                async with async_sessionmaker(f.engine).begin() as session:
                    approval = await session.get(SourceCostAuthorization, reservation.id)
                    expires = approval.expires_at
                original = source_select_effects._live_job

                async def expired_clock(*args):
                    access, _, deadline = await original(*args)
                    return access, expires, deadline

                monkeypatch.setattr(
                    "backend.app.services.source_select_effects._live_job", expired_clock
                )
            calls = decrypt.await_count
            with pytest.raises((AccessDenied, StaleJobLease)):
                await ledger.mark_issued(identity, lease, reservation.id)
            assert decrypt.await_count == calls and await count(f, reservation.id) == 0

    asyncio.run(run())


def test_mapping_revocation_after_independent_read_blocks_select_intent(monkeypatch):
    async def run():
        async with select_ledger(monkeypatch) as (fixture, ledger, _):
            f, _, _, lease, mapping, revoker, reservation, _, _, _ = fixture
            original = ledger._mappings.resolve
            calls = 0

            async def revoked_after_scope(*args, **kwargs):
                nonlocal calls
                scope = await original(*args, **kwargs)
                calls += 1
                if calls == 2:
                    await revoker.revoke(f.identity(), mapping.id)
                return scope

            monkeypatch.setattr(ledger._mappings, "resolve", revoked_after_scope)
            with pytest.raises(AccessDenied):
                await ledger.mark_issued(f.identity(), lease, reservation.id)
            assert calls == 2 and await count(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("deferred", [False, True])
def test_select_audit_failure_never_commits_an_issued_effect(monkeypatch, deferred):
    async def run():
        async with select_ledger(monkeypatch) as (fixture, ledger, _):
            f, _, _, lease, _, _, reservation, _, _, _ = fixture
            if deferred:
                async with deferred_audit_failure(f, SourceProbeAction.SELECT_ISSUED):
                    with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                        await ledger.mark_issued(f.identity(), lease, reservation.id)
            else:
                original = AuditRepository.record

                async def reject(self, action, *args, **kwargs):
                    if action == SourceProbeAction.SELECT_ISSUED:
                        raise RuntimeError("synthetic SELECT audit rejection")
                    return await original(self, action, *args, **kwargs)

                monkeypatch.setattr(AuditRepository, "record", reject)
                with pytest.raises(RuntimeError, match="synthetic SELECT audit rejection"):
                    await ledger.mark_issued(f.identity(), lease, reservation.id)
            assert await count(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["UPDATE", "DELETE", "TRUNCATE"])
def test_select_effects_are_immutable_with_test_mutation_privileges(monkeypatch, operation):
    async def run():
        async with select_ledger(monkeypatch) as (fixture, ledger, _):
            f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
            await ledger.mark_issued(f.identity(), lease, reservation.id)
            async with inputs.reads.begin() as session:
                role = await session.scalar(text("SELECT current_user"))
            quoted = f.engine.dialect.identifier_preparer.quote(role)
            async with async_sessionmaker(f.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE,DELETE,TRUNCATE ON source_select_issued_effects, "
                        f"source_select_credential_resolutions, source_result_records TO {quoted}"
                    )
                )
            statement = {
                "UPDATE": "UPDATE source_select_issued_effects SET kind=kind WHERE false",
                "DELETE": "DELETE FROM source_select_issued_effects WHERE false",
                "TRUNCATE": (
                    "TRUNCATE source_select_issued_effects, source_select_credential_resolutions, "
                    "source_result_records"
                ),
            }[operation]
            with pytest.raises(DBAPIError, match="source mappings are immutable"):
                async with inputs.reads.begin() as session:
                    await session.execute(text(statement))

    asyncio.run(run())


@pytest.mark.parametrize("change", ["sql", "explain", "envelope", "deadline"])
def test_native_select_guard_requires_exact_current_cost_binding(monkeypatch, change):
    async def run():
        async with select_ledger(monkeypatch) as (fixture, ledger, _):
            f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
            await ledger.mark_issued(f.identity(), lease, reservation.id)
            async with async_sessionmaker(f.engine).begin() as session:
                row = await session.get(SourceSelectIssuedEffect, reservation.id)
                approval = await session.get(SourceCostAuthorization, reservation.id)
                values = {c.name: getattr(row, c.name) for c in row.__table__.columns}
                cost_expiry = approval.expires_at
            if change == "deadline":
                values["expires_at"] = cost_expiry + timedelta(seconds=1)
            else:
                values[change + "_sha256" if change != "envelope" else "envelope_sha256"] = "0" * 64
            with pytest.raises(
                DBAPIError, match="SELECT issuance requires exact current cost authorization"
            ):
                async with inputs.reads.begin() as session:
                    await set_tenant_context(session, f.organizations[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id',:owner,true)"),
                        {"owner": str(f.memberships[0])},
                    )
                    session.add(SourceSelectIssuedEffect(**values))
                    await session.flush()

    asyncio.run(run())


@pytest.mark.parametrize("limit", [0, 1001])
def test_native_select_row_budget_cannot_be_unbounded(monkeypatch, limit):
    async def run():
        async with select_ledger(monkeypatch) as (fixture, ledger, _):
            f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
            await ledger.mark_issued(f.identity(), lease, reservation.id)
            async with async_sessionmaker(f.engine).begin() as session:
                row = await session.get(SourceSelectIssuedEffect, reservation.id)
                values = {c.name: getattr(row, c.name) for c in row.__table__.columns}
            values["row_limit"] = limit
            with pytest.raises(DBAPIError, match="ck_source_select_rows"):
                async with inputs.reads.begin() as session:
                    await set_tenant_context(session, f.organizations[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id',:owner,true)"),
                        {"owner": str(f.memberships[0])},
                    )
                    session.add(SourceSelectIssuedEffect(**values))
                    await session.flush()

    asyncio.run(run())


def test_select_effect_rls_is_exact_owner_and_tenant(monkeypatch):
    async def run():
        async with select_ledger(monkeypatch) as (fixture, ledger, _):
            f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
            await ledger.mark_issued(f.identity(), lease, reservation.id)
            for organization, owner, expected in (
                (None, None, 0),
                (f.organizations[0], f.memberships[0], 1),
                (f.organizations[1], f.memberships[0], 0),
                (f.organizations[0], f.memberships[1], 0),
            ):
                async with inputs.reads.begin() as session:
                    if organization is not None:
                        await set_tenant_context(session, organization)
                    if owner is not None:
                        await session.execute(
                            text("SELECT set_config('querypilot.question_owner_id',:owner,true)"),
                            {"owner": str(owner)},
                        )
                    assert (
                        await session.scalar(
                            select(func.count())
                            .select_from(SourceSelectIssuedEffect)
                            .where(SourceSelectIssuedEffect.id == reservation.id)
                        )
                        == expected
                    )

    asyncio.run(run())
