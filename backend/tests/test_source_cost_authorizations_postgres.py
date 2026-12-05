import asyncio
from contextlib import asynccontextmanager
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.sql.explain import assess_postgres_explain
from backend.app.models import Membership, SourceCostAuthorization
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.source_probe_effects import SourceProbeAction
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.source_cost_authorizations import (
    SourceCostAlreadyAuthorized,
    SourceCostAuthorizationWriter,
)
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_source_probe_costs_postgres import reader_for
from backend.tests.test_source_probe_driver_postgres import driver_fixture

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


@asynccontextmanager
async def authorizations(monkeypatch, cost=1):
    async with driver_fixture(monkeypatch) as fixture:
        f, inputs, _, lease, _, _, reservation, driver, _, probe = fixture
        probe.return_value = assess_postgres_explain(
            (
                '[{"Plan":{"Node Type":"Seq Scan","Total Cost":'
                + str(cost)
                + ',"Plan Rows":32,"Plan Width":8}}]'
            ).encode("ascii")
        )
        await driver.run(f.identity(), lease, reservation.id)
        reader, decrypt = await reader_for(f, inputs, driver._estimates, monkeypatch)
        async with inputs.reads.begin() as session:
            role = await session.scalar(text("SELECT current_user"))
        quoted = f.engine.dialect.identifier_preparer.quote(role)
        async with async_sessionmaker(f.engine).begin() as session:
            await session.execute(
                text(f"GRANT SELECT,INSERT ON source_cost_authorizations TO {quoted}")
            )
        expected = {
            "expected_sql_sha256": (
                await reader.read(f.identity(), lease, reservation.id)
            ).sql_sha256,
            "expected_explain_sha256": probe.return_value.explain_sha256,
        }
        yield fixture, SourceCostAuthorizationWriter(inputs.reads, reader), expected, decrypt


async def count(f, probe_id):
    async with async_sessionmaker(f.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(SourceCostAuthorization)
            .where(SourceCostAuthorization.id == probe_id)
        )


@pytest.mark.parametrize(("cost", "review"), [(1, False), (15000, True)])
def test_cost_authorization_is_bounded_exact_and_not_select_issuance(monkeypatch, cost, review):
    async def run():
        async with authorizations(monkeypatch, cost) as (fixture, writer, expected, decrypt):
            f, _, jobs, lease, _, _, reservation, _, transports, probe = fixture
            result = await writer.authorize(
                f.identity(), lease, reservation.id, **expected, review_approved=review
            )
            assert result.status == "requires_separate_select_issuance"
            assert result.expires_at <= lease.expires_at
            assert await count(f, reservation.id) == 1
            assert (await jobs.get(f.identity(), lease.job_id)).status == "running"
            calls = decrypt.await_count
            with pytest.raises(SourceCostAlreadyAuthorized):
                await writer.authorize(f.identity(), lease, reservation.id, **expected)
            assert decrypt.await_count == calls
            assert len(transports) == probe.await_count == 1
            async with async_sessionmaker(f.engine).begin() as session:
                stored = await session.get(SourceCostAuthorization, result.id)
                assert 0 < (stored.expires_at - stored.created_at).total_seconds() <= 60
                assert stored.mode == ("explicit_review" if review else "within_estimate")

    asyncio.run(run())


@pytest.mark.parametrize("change", ["review", "hard", "sql", "explain"])
def test_unapproved_or_stale_cost_consent_never_persists(monkeypatch, change):
    async def run():
        cost = 15000 if change == "review" else 150000 if change == "hard" else 1
        async with authorizations(monkeypatch, cost) as (fixture, writer, expected, _):
            f, _, _, lease, _, _, reservation, _, _, _ = fixture
            if change == "sql":
                expected["expected_sql_sha256"] = "0" * 64
            elif change == "explain":
                expected["expected_explain_sha256"] = "0" * 64
            with pytest.raises(AccessDenied):
                await writer.authorize(
                    f.identity(),
                    lease,
                    reservation.id,
                    **expected,
                    review_approved=change == "hard",
                )
            assert await count(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("change", ["foreign", "cancel", "mapping"])
def test_cost_consent_requires_current_owned_authority_before_unwrap(monkeypatch, change):
    async def run():
        async with authorizations(monkeypatch) as (fixture, writer, expected, decrypt):
            f, _, jobs, lease, mapping, revoker, reservation, _, _, _ = fixture
            identity = f.identity()
            if change == "foreign":
                identity = f.identity(1)
            elif change == "cancel":
                await jobs.cancel(identity, lease.job_id)
            else:
                await revoker.revoke(identity, mapping.id)
            calls = decrypt.await_count
            with pytest.raises((AccessDenied, StaleJobLease)):
                await writer.authorize(identity, lease, reservation.id, **expected)
            assert decrypt.await_count == calls
            assert await count(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("deferred", [False, True])
def test_cost_consent_audit_failure_rolls_back_authority(monkeypatch, deferred):
    async def run():
        async with authorizations(monkeypatch) as (fixture, writer, expected, _):
            f, _, _, lease, _, _, reservation, _, _, _ = fixture
            if deferred:
                async with deferred_audit_failure(f, SourceProbeAction.COST_AUTHORIZED):
                    with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                        await writer.authorize(f.identity(), lease, reservation.id, **expected)
            else:
                original = AuditRepository.record

                async def reject(self, action, *args, **kwargs):
                    if action == SourceProbeAction.COST_AUTHORIZED:
                        raise RuntimeError("synthetic consent audit rejection")
                    return await original(self, action, *args, **kwargs)

                monkeypatch.setattr(AuditRepository, "record", reject)
                with pytest.raises(RuntimeError, match="synthetic consent audit rejection"):
                    await writer.authorize(f.identity(), lease, reservation.id, **expected)
            assert await count(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["UPDATE", "DELETE", "TRUNCATE"])
def test_cost_authorizations_are_immutable_with_test_mutation_privileges(monkeypatch, operation):
    async def run():
        async with authorizations(monkeypatch) as (fixture, writer, expected, _):
            f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
            await writer.authorize(f.identity(), lease, reservation.id, **expected)
            async with inputs.reads.begin() as session:
                role = await session.scalar(text("SELECT current_user"))
            quoted = f.engine.dialect.identifier_preparer.quote(role)
            async with async_sessionmaker(f.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE,DELETE,TRUNCATE ON source_cost_authorizations, "
                        "source_select_issued_effects, "
                        f"source_select_credential_resolutions, source_result_records TO {quoted}"
                    )
                )
            statement = {
                "UPDATE": "UPDATE source_cost_authorizations SET mode=mode WHERE false",
                "DELETE": "DELETE FROM source_cost_authorizations WHERE false",
                "TRUNCATE": (
                    "TRUNCATE source_cost_authorizations, source_select_issued_effects, "
                    "source_select_credential_resolutions, source_result_records"
                ),
            }[operation]
            with pytest.raises(DBAPIError, match="source mappings are immutable"):
                async with inputs.reads.begin() as session:
                    await session.execute(text(statement))

    asyncio.run(run())


@pytest.mark.parametrize("change", ["sql", "envelope", "source", "catalog"])
def test_native_cost_guard_pins_exact_driver_and_encrypted_estimate(monkeypatch, change):
    async def run():
        async with authorizations(monkeypatch) as (fixture, writer, expected, _):
            f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
            await writer.authorize(f.identity(), lease, reservation.id, **expected)
            async with async_sessionmaker(f.engine).begin() as session:
                row = await session.get(SourceCostAuthorization, reservation.id)
                values = {c.name: getattr(row, c.name) for c in row.__table__.columns}
            field = {
                "sql": "sql_sha256",
                "envelope": "envelope_sha256",
                "source": "source_id",
                "catalog": "catalog_version_id",
            }[change]
            values[field] = "0" * 64 if change in {"sql", "envelope"} else uuid4()
            with pytest.raises(
                DBAPIError, match="cost authorization requires exact driver and estimate"
            ):
                async with inputs.reads.begin() as session:
                    await set_tenant_context(session, f.organizations[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id',:owner,true)"),
                        {"owner": str(f.memberships[0])},
                    )
                    session.add(SourceCostAuthorization(**values))
                    await session.flush()

    asyncio.run(run())


def test_soft_review_requires_current_owner_administrator(monkeypatch):
    async def run():
        async with authorizations(monkeypatch, 15000) as (fixture, writer, expected, _):
            f, _, _, lease, _, _, reservation, _, _, _ = fixture
            async with async_sessionmaker(f.engine).begin() as session:
                await session.execute(
                    update(Membership)
                    .where(Membership.id == f.memberships[0])
                    .values(role="ANALYST")
                )
            with pytest.raises(AccessDenied):
                await writer.authorize(
                    f.identity(), lease, reservation.id, **expected, review_approved=True
                )
            assert await count(f, reservation.id) == 0

    asyncio.run(run())


def test_cost_authorization_rls_requires_exact_owner_and_tenant(monkeypatch):
    async def run():
        async with authorizations(monkeypatch) as (fixture, writer, expected, _):
            f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
            await writer.authorize(f.identity(), lease, reservation.id, **expected)
            for organization, owner, expected_count in (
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
                            .select_from(SourceCostAuthorization)
                            .where(SourceCostAuthorization.id == reservation.id)
                        )
                        == expected_count
                    )

    asyncio.run(run())
