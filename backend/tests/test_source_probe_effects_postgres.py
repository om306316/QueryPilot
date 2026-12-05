import asyncio
from contextlib import asynccontextmanager
from datetime import timedelta

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.models import QueryReservation, SourceProbeIssuedEffect
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.source_probe_effects import SourceProbeConflict, SourceProbeUnavailable
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.source_probe_effects import SourceProbeEffectLedger
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_query_reservations_postgres import reservations

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


@asynccontextmanager
async def probes(monkeypatch):
    async with reservations(monkeypatch) as (
        f,
        inputs,
        jobs,
        lease,
        _,
        mapping,
        revoker,
        _,
        writer,
    ):
        async with inputs.reads.begin() as session:
            role = await session.scalar(text("SELECT current_user"))
        quoted = f.engine.dialect.identifier_preparer.quote(role)
        async with async_sessionmaker(f.engine).begin() as session:
            await session.execute(
                text(f"GRANT SELECT,INSERT ON source_probe_issued_effects TO {quoted}")
            )
        reservation = await writer.reserve(f.identity(), lease, mapping.id, 0)
        ledger = SourceProbeEffectLedger(inputs.reads, writer._plans, writer._mappings)
        yield f, inputs, jobs, lease, mapping, revoker, reservation, ledger


def test_probe_issuance_is_unique_unknown_and_does_not_complete_the_job(monkeypatch):
    async def run():
        async with probes(monkeypatch) as (f, inputs, jobs, lease, _, _, reservation, ledger):
            receipt = await ledger.mark_issued(f.identity(), lease, reservation.id)
            assert receipt.id == reservation.id
            assert receipt.kind == "plain_explain" and receipt.status == "issued_unknown"
            assert receipt.expires_at <= reservation.expires_at
            assert (await jobs.get(f.identity(), lease.job_id)).status == "running"
            with pytest.raises(SourceProbeConflict):
                await ledger.mark_issued(f.identity(), lease, reservation.id)
            async with inputs.reads.begin() as session:
                await load_question_owner(session, f.identity())
                assert (
                    await session.scalar(select(func.count()).select_from(SourceProbeIssuedEffect))
                    == 1
                )

    asyncio.run(run())


@pytest.mark.parametrize("change", ["foreign", "mapping", "cancel"])
def test_unowned_revoked_or_cancelled_reservations_cannot_issue_a_probe(monkeypatch, change):
    async def run():
        async with probes(monkeypatch) as (
            f,
            inputs,
            jobs,
            lease,
            mapping,
            revoker,
            reservation,
            ledger,
        ):
            identity = f.identity()
            if change == "foreign":
                identity = f.identity(1)
            elif change == "mapping":
                await revoker.revoke(identity, mapping.id)
            else:
                await jobs.cancel(identity, lease.job_id)
            calls = inputs.unwrapper.calls
            with pytest.raises((AccessDenied, StaleJobLease)):
                await ledger.mark_issued(identity, lease, reservation.id)
            assert inputs.unwrapper.calls == calls
            async with async_sessionmaker(f.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(SourceProbeIssuedEffect)
                        .where(SourceProbeIssuedEffect.id == reservation.id)
                    )
                    == 0
                )

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["UPDATE", "DELETE", "TRUNCATE"])
def test_probe_issued_marker_is_immutable_even_for_privileged_mutation_grants(
    monkeypatch, operation
):
    async def run():
        async with probes(monkeypatch) as (f, inputs, _, lease, _, _, reservation, ledger):
            await ledger.mark_issued(f.identity(), lease, reservation.id)
            async with inputs.reads.begin() as session:
                role = await session.scalar(text("SELECT current_user"))
            quoted = f.engine.dialect.identifier_preparer.quote(role)
            async with async_sessionmaker(f.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE,DELETE,TRUNCATE ON source_probe_issued_effects, "
                        f"source_probe_credential_resolutions, source_probe_estimate_records, "
                        f"source_probe_driver_observations, source_cost_authorizations, "
                        f"source_select_issued_effects, source_select_credential_resolutions, "
                        f"source_result_records "
                        f"TO {quoted}"
                    )
                )
            statement = {
                "UPDATE": "UPDATE source_probe_issued_effects SET kind=kind WHERE false",
                "DELETE": "DELETE FROM source_probe_issued_effects WHERE false",
                "TRUNCATE": "TRUNCATE source_probe_issued_effects, "
                "source_probe_credential_resolutions, source_probe_estimate_records, "
                "source_probe_driver_observations, source_cost_authorizations, "
                "source_select_issued_effects, source_select_credential_resolutions, "
                "source_result_records",
            }[operation]
            with pytest.raises(DBAPIError, match="source mappings are immutable"):
                async with inputs.reads.begin() as session:
                    await load_question_owner(session, f.identity())
                    await session.execute(text(statement))

    asyncio.run(run())


def test_probe_audit_failure_does_not_commit_the_issued_marker(monkeypatch):
    async def run():
        async with probes(monkeypatch) as (f, inputs, _, lease, _, _, reservation, ledger):
            original = AuditRepository.record

            async def record(repository, action, *args):
                if action == "source.probe.issued":
                    raise RuntimeError("probe audit")
                return await original(repository, action, *args)

            with monkeypatch.context() as patch:
                patch.setattr(AuditRepository, "record", record)
                with pytest.raises(RuntimeError, match="probe audit"):
                    await ledger.mark_issued(f.identity(), lease, reservation.id)
            async with inputs.reads.begin() as session:
                await load_question_owner(session, f.identity())
                assert (
                    await session.scalar(select(func.count()).select_from(SourceProbeIssuedEffect))
                    == 0
                )
            await ledger.mark_issued(f.identity(), lease, reservation.id)

    asyncio.run(run())


def test_revocation_after_mapping_unwrap_still_denies_probe_issuance(monkeypatch):
    async def run():
        async with probes(monkeypatch) as (f, _, _, lease, mapping, revoker, reservation, ledger):
            original = ledger._mappings.resolve

            async def revoked(*args, **kwargs):
                scope = await original(*args, **kwargs)
                await revoker.revoke(f.identity(), mapping.id)
                return scope

            monkeypatch.setattr(ledger._mappings, "resolve", revoked)
            with pytest.raises(SourceProbeUnavailable):
                await ledger.mark_issued(f.identity(), lease, reservation.id)

    asyncio.run(run())


def test_probe_rls_requires_exact_owner_and_organization(monkeypatch):
    async def run():
        async with probes(monkeypatch) as (f, inputs, _, lease, _, _, reservation, ledger):
            await ledger.mark_issued(f.identity(), lease, reservation.id)
            for organization, owner, expected in (
                (None, None, 0),
                (f.organizations[0], None, 0),
                (f.organizations[1], f.memberships[0], 0),
                (f.organizations[0], f.memberships[1], 0),
                (f.organizations[0], f.memberships[0], 1),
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
                            select(func.count()).select_from(SourceProbeIssuedEffect)
                        )
                        == expected
                    )

    asyncio.run(run())


def test_native_probe_cannot_claim_select_or_extend_the_exact_reservation(monkeypatch):
    async def run():
        async with probes(monkeypatch) as (f, inputs, _, lease, _, _, reservation, _):
            for kind, expiry in (
                ("select", reservation.expires_at),
                ("plain_explain", reservation.expires_at + timedelta(microseconds=1)),
            ):
                with pytest.raises(DBAPIError, match="current exact reservation"):
                    async with inputs.reads.begin() as session:
                        await load_question_owner(session, f.identity())
                        await session.execute(
                            SourceProbeIssuedEffect.__table__.insert().values(
                                id=reservation.id,
                                organization_id=f.organizations[0],
                                creator_membership_id=f.memberships[0],
                                job_id=lease.job_id,
                                lease_token=lease.token,
                                plan_id=reservation.plan_id,
                                source_id=(
                                    await session.scalar(
                                        select(QueryReservation.source_id).where(
                                            QueryReservation.id == reservation.id
                                        )
                                    )
                                ),
                                mapping_id=reservation.mapping_id,
                                statement_index=reservation.statement_index,
                                created_at=reservation.created_at,
                                expires_at=expiry,
                                kind=kind,
                            )
                        )

    asyncio.run(run())
