import asyncio
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.sql.explain import EstimatePolicy, assess_postgres_explain
from backend.app.connectors.credentials import CredentialDecryptor
from backend.app.models import AuditEvent
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.source_probe_effects import SourceProbeAction
from backend.app.security.source_probe_observations import (
    SourceProbeEstimateDecryptor,
    SourceProbeObservationProtectionError,
)
from backend.app.services.source_probe_costs import SourceProbeCostReader
from backend.app.services.source_probe_estimates import SourceProbeEstimateReader
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_source_probe_driver_postgres import driver_fixture
from backend.tests.test_source_probe_estimates_postgres import assessment, estimates

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


async def reader_for(f, inputs, writer, monkeypatch, **kwargs):
    async with inputs.reads.begin() as session:
        role = await session.scalar(text("SELECT current_user"))
    quoted = f.engine.dialect.identifier_preparer.quote(role)
    async with async_sessionmaker(f.engine).begin() as session:
        await session.execute(
            text(
                "GRANT SELECT ON source_probe_estimate_records,source_probe_driver_observations "
                f"TO {quoted}"
            )
        )
    decryptor = SourceProbeEstimateDecryptor(CredentialDecryptor(inputs.unwrapper.keys))
    decrypt = AsyncMock(wraps=decryptor.decrypt)
    monkeypatch.setattr(decryptor, "decrypt", decrypt)
    reader = SourceProbeEstimateReader(inputs.reads, writer._plans, writer._mappings, decryptor)
    return SourceProbeCostReader(inputs.reads, reader, **kwargs), decrypt


async def cost_audits(f, probe_id):
    async with async_sessionmaker(f.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(
                AuditEvent.action == SourceProbeAction.COST_ASSESSED,
                AuditEvent.resource_id == probe_id,
            )
        )


@pytest.mark.parametrize(
    ("cost", "status"),
    [
        (1, "requires_select_issuance"),
        (15000, "requires_explicit_cost_approval"),
        (150000, "hard_rejected"),
    ],
)
def test_verified_cost_assessment_never_promotes_review_or_rejection(monkeypatch, cost, status):
    async def run():
        async with driver_fixture(monkeypatch) as (
            f,
            inputs,
            jobs,
            lease,
            _,
            _,
            reservation,
            driver,
            transports,
            probe,
        ):
            probe.return_value = assess_postgres_explain(
                (
                    '[{"Plan":{"Node Type":"Seq Scan","Total Cost":'
                    + str(cost)
                    + ',"Plan Rows":32,"Plan Width":8}}]'
                ).encode("ascii")
            )
            await driver.run(f.identity(), lease, reservation.id)
            reader, decrypt = await reader_for(f, inputs, driver._estimates, monkeypatch)
            result = await reader.read(f.identity(), lease, reservation.id)
            assert result.status == status
            assert result.assessment == probe.return_value
            assert result.assessment.explain_sha256 not in repr(result)
            assert decrypt.await_count == 1
            assert await cost_audits(f, reservation.id) == 1
            assert len(transports) == probe.await_count == 1
            assert (await jobs.get(f.identity(), lease.job_id)).status == "running"

    asyncio.run(run())


def test_caller_staged_estimate_is_not_driver_evidence_and_never_unwraps(monkeypatch):
    async def run():
        async with estimates(monkeypatch) as (f, inputs, _, lease, _, _, reservation, writer):
            await writer.create(f.identity(), lease, reservation.id, assessment())
            reader, decrypt = await reader_for(f, inputs, writer, monkeypatch)
            calls = inputs.unwrapper.calls
            with pytest.raises(AccessDenied):
                await reader.read(f.identity(), lease, reservation.id)
            assert decrypt.await_count == 0 and inputs.unwrapper.calls == calls
            assert await cost_audits(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("change", ["foreign", "cancel", "mapping"])
def test_unavailable_cost_context_denies_before_protected_reads(monkeypatch, change):
    async def run():
        async with driver_fixture(monkeypatch) as (
            f,
            inputs,
            jobs,
            lease,
            mapping,
            revoker,
            reservation,
            driver,
            _,
            _,
        ):
            await driver.run(f.identity(), lease, reservation.id)
            reader, decrypt = await reader_for(f, inputs, driver._estimates, monkeypatch)
            identity = f.identity()
            if change == "foreign":
                identity = f.identity(1)
            elif change == "cancel":
                await jobs.cancel(identity, lease.job_id)
            else:
                await revoker.revoke(identity, mapping.id)
            calls = inputs.unwrapper.calls
            with pytest.raises((AccessDenied, StaleJobLease)):
                await reader.read(identity, lease, reservation.id)
            assert decrypt.await_count == 0 and inputs.unwrapper.calls == calls
            assert await cost_audits(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("change", ["mapping", "cancel", "retention"])
def test_cost_context_is_current_after_protected_reader_returns(monkeypatch, change):
    async def run():
        async with driver_fixture(monkeypatch) as (
            f,
            inputs,
            jobs,
            lease,
            mapping,
            revoker,
            reservation,
            driver,
            _,
            _,
        ):
            await driver.run(f.identity(), lease, reservation.id)
            reader, decrypt = await reader_for(f, inputs, driver._estimates, monkeypatch)
            original = reader._estimates.read

            async def invalidate(*args):
                restored = await original(*args)
                if change == "mapping":
                    await revoker.revoke(f.identity(), mapping.id)
                elif change == "cancel":
                    await jobs.cancel(f.identity(), lease.job_id)
                else:
                    monkeypatch.setattr(
                        "backend.app.services.source_probe_estimates.database_clock",
                        AsyncMock(return_value=restored.retain_until),
                    )
                return restored

            monkeypatch.setattr(reader._estimates, "read", invalidate)
            with pytest.raises((AccessDenied, StaleJobLease)):
                await reader.read(f.identity(), lease, reservation.id)
            assert decrypt.await_count == 1
            assert await cost_audits(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("deferred", [False, True])
def test_cost_audit_failure_never_returns_decision(monkeypatch, deferred):
    async def run():
        async with driver_fixture(monkeypatch) as (
            f,
            inputs,
            _,
            lease,
            _,
            _,
            reservation,
            driver,
            _,
            _,
        ):
            await driver.run(f.identity(), lease, reservation.id)
            reader, _ = await reader_for(f, inputs, driver._estimates, monkeypatch)
            if deferred:
                async with deferred_audit_failure(f, SourceProbeAction.COST_ASSESSED):
                    with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                        await reader.read(f.identity(), lease, reservation.id)
            else:
                original = AuditRepository.record

                async def reject(self, action, *args, **kwargs):
                    if action == SourceProbeAction.COST_ASSESSED:
                        raise RuntimeError("synthetic cost audit rejection")
                    return await original(self, action, *args, **kwargs)

                monkeypatch.setattr(AuditRepository, "record", reject)
                with pytest.raises(RuntimeError, match="synthetic cost audit rejection"):
                    await reader.read(f.identity(), lease, reservation.id)
            assert await cost_audits(f, reservation.id) == 0

    asyncio.run(run())


def test_cost_reader_requires_current_trusted_policy_not_staged_policy(monkeypatch):
    async def run():
        async with driver_fixture(monkeypatch) as (
            f,
            inputs,
            _,
            lease,
            _,
            _,
            reservation,
            driver,
            _,
            _,
        ):
            await driver.run(f.identity(), lease, reservation.id)
            reader, _ = await reader_for(
                f,
                inputs,
                driver._estimates,
                monkeypatch,
                policy=EstimatePolicy(soft_node_rows=1),
            )
            with pytest.raises(SourceProbeObservationProtectionError):
                await reader.read(f.identity(), lease, reservation.id)
            assert await cost_audits(f, reservation.id) == 0

    asyncio.run(run())
