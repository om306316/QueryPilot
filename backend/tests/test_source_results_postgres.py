import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import timedelta
from decimal import Decimal
from unittest.mock import AsyncMock

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.sql.admission import Binding
from backend.app.connectors.credentials import CredentialEnvelope
from backend.app.connectors.postgres_query_reader import SourceQueryResult
from backend.app.models import SourceResultRecord, SourceSelectIssuedEffect
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.source_probe_effects import SourceProbeAction
from backend.app.security.source_probe_observations import SourceProbeObservationContext
from backend.app.security.source_results import (
    SourceResultContext,
    SourceResultDecryptor,
    SourceResultEncryptor,
)
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services import source_results
from backend.app.services.metric_plan_payloads import PlanBinding
from backend.app.services.source_results import SourceResultAlreadyStaged, SourceResultWriter
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_source_select_credentials_postgres import select_credentials

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


@asynccontextmanager
async def result_writer(monkeypatch, *, resolved=True, cost=1):
    async with select_credentials(monkeypatch, cost=cost) as (fixture, resolver):
        f, inputs, _, lease, _, _, reservation, _, _, probe = fixture
        if resolved:
            await resolver.resolve(f.identity(), lease, reservation.id)
        async with inputs.reads.begin() as session:
            role = await session.scalar(text("SELECT current_user"))
        quoted = f.engine.dialect.identifier_preparer.quote(role)
        async with async_sessionmaker(f.engine).begin() as session:
            await session.execute(text(f"GRANT INSERT ON source_result_records TO {quoted}"))
            await session.execute(
                text(
                    "GRANT SELECT (id,organization_id,creator_membership_id) "
                    f"ON source_result_records TO {quoted}"
                )
            )
        encryptor = SourceResultEncryptor(inputs.unwrapper.keys)
        encrypted = AsyncMock(wraps=encryptor.encrypt)
        monkeypatch.setattr(encryptor, "encrypt", encrypted)
        writer = SourceResultWriter(
            inputs.reads, resolver._costs, resolver._plans, resolver._mappings, encryptor
        )
        payload = await resolver._plans.read(f.identity(), lease)
        result = SourceQueryResult(
            sql_sha256=payload.queries[0].sql_sha256,
            estimate=probe.return_value,
            columns=("metric_value",),
            rows=((PlanBinding.from_binding(Binding("metric_value", Decimal("10"))),),),
        )
        yield fixture, writer, result, encrypted


async def count(f, select_id):
    async with async_sessionmaker(f.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(SourceResultRecord)
            .where(SourceResultRecord.id == select_id)
        )


def stored_context(row):
    return SourceResultContext(
        SourceProbeObservationContext(
            row.organization_id,
            row.creator_membership_id,
            row.job_id,
            row.lease_token,
            row.plan_id,
            row.id,
            row.mapping_id,
            row.source_id,
            row.catalog_version_id,
            row.credential_version_id,
            row.id,
            row.statement_index,
            row.sql_sha256,
            row.created_at,
            row.retain_until,
        ),
        row.row_limit,
        row.result_explain_sha256,
        row.mode,
    )


@pytest.mark.parametrize("cost", [1, 15000])
def test_result_staging_is_encrypted_unique_unverified_and_never_dispatches(monkeypatch, cost):
    async def run():
        async with result_writer(monkeypatch, cost=cost) as (fixture, writer, result, encrypted):
            f, inputs, jobs, lease, _, _, reservation, driver, transports, probe = fixture
            credentials = driver._credentials._decryptor._unwrapper.calls
            receipt = await writer.create(f.identity(), lease, reservation.id, result)
            assert receipt.status == "staged_unverified" and await count(f, reservation.id) == 1
            assert len(transports) == probe.await_count == 1
            assert driver._credentials._decryptor._unwrapper.calls == credentials
            assert (await jobs.get(f.identity(), lease.job_id)).status == "running"
            async with async_sessionmaker(f.engine).begin() as session:
                stored = await session.get(SourceResultRecord, reservation.id)
                issued = await session.get(SourceSelectIssuedEffect, reservation.id)
                assert stored.expires_at == issued.expires_at
                assert (
                    stored.row_count == stored.column_count == 1
                    and stored.row_limit == issued.row_limit
                )
                assert (stored.retain_until - stored.created_at).total_seconds() == 3600
                restored = await SourceResultDecryptor(inputs.unwrapper.keys).decrypt(
                    CredentialEnvelope(
                        stored.key_id,
                        stored.wrapped_key,
                        stored.nonce,
                        stored.ciphertext,
                        stored.envelope_version,
                    ),
                    stored_context(stored),
                )
                assert restored == result and restored.rows[0][0].binding().value == Decimal("10")
            calls = encrypted.await_count
            with pytest.raises(SourceResultAlreadyStaged):
                await writer.create(f.identity(), lease, reservation.id, result)
            assert encrypted.await_count == calls
            with pytest.raises(DBAPIError, match="permission denied"):
                async with inputs.reads.begin() as session:
                    await session.execute(text("SELECT ciphertext FROM source_result_records"))

    asyncio.run(run())


@pytest.mark.parametrize("change", ["foreign", "cancel", "mapping", "missing", "expired"])
def test_result_staging_requires_current_resolved_select_before_encryption(monkeypatch, change):
    async def run():
        async with result_writer(monkeypatch, resolved=change != "missing") as (
            fixture,
            writer,
            result,
            encrypted,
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
                    issued = await session.get(SourceSelectIssuedEffect, reservation.id)
                    expires = issued.expires_at

                async def expired_clock(session):
                    return expires

                monkeypatch.setattr(source_results, "database_clock", expired_clock)
            with pytest.raises((AccessDenied, StaleJobLease)):
                await writer.create(identity, lease, reservation.id, result)
            assert encrypted.await_count == 0 and await count(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("field", ["total_cost", "max_node_rows", "max_row_volume_bytes"])
def test_result_cannot_claim_unapproved_fresh_cost_growth(monkeypatch, field):
    async def run():
        async with result_writer(monkeypatch) as (fixture, writer, result, encrypted):
            f, _, _, lease, _, _, reservation, _, _, _ = fixture
            fresh = replace(
                result.estimate.estimate, **{field: getattr(result.estimate.estimate, field) + 1}
            )
            result = result.model_copy(
                update={"estimate": replace(result.estimate, estimate=fresh)}
            )
            with pytest.raises(AccessDenied):
                await writer.create(f.identity(), lease, reservation.id, result)
            assert encrypted.await_count == 0 and await count(f, reservation.id) == 0

    asyncio.run(run())


def test_mapping_revocation_during_result_wrap_can_commit_and_blocks_staging(monkeypatch):
    async def run():
        async with result_writer(monkeypatch) as (fixture, writer, result, encrypted):
            f, _, _, lease, mapping, revoker, reservation, _, _, _ = fixture

            async def revoked_after_wrap(*args, **kwargs):
                envelope = await encrypted(*args, **kwargs)
                await revoker.revoke(f.identity(), mapping.id)
                return envelope

            monkeypatch.setattr(writer._encryptor, "encrypt", revoked_after_wrap)
            with pytest.raises(AccessDenied):
                await writer.create(f.identity(), lease, reservation.id, result)
            assert encrypted.await_count == 1 and await count(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("deferred", [False, True])
def test_result_audit_failure_rolls_back_encrypted_staging(monkeypatch, deferred):
    async def run():
        async with result_writer(monkeypatch) as (fixture, writer, result, _):
            f, _, _, lease, _, _, reservation, _, _, _ = fixture
            if deferred:
                async with deferred_audit_failure(f, SourceProbeAction.RESULT_STAGED):
                    with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                        await writer.create(f.identity(), lease, reservation.id, result)
            else:
                original = AuditRepository.record

                async def reject(self, action, *args, **kwargs):
                    if action == SourceProbeAction.RESULT_STAGED:
                        raise RuntimeError("synthetic result audit rejection")
                    return await original(self, action, *args, **kwargs)

                monkeypatch.setattr(AuditRepository, "record", reject)
                with pytest.raises(RuntimeError, match="synthetic result audit rejection"):
                    await writer.create(f.identity(), lease, reservation.id, result)
            assert await count(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["UPDATE", "DELETE", "TRUNCATE"])
def test_result_records_are_immutable_with_test_mutation_privileges(monkeypatch, operation):
    async def run():
        async with result_writer(monkeypatch) as (fixture, writer, result, _):
            f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
            await writer.create(f.identity(), lease, reservation.id, result)
            async with inputs.reads.begin() as session:
                role = await session.scalar(text("SELECT current_user"))
            quoted = f.engine.dialect.identifier_preparer.quote(role)
            async with async_sessionmaker(f.engine).begin() as session:
                await session.execute(
                    text(f"GRANT UPDATE,DELETE,TRUNCATE ON source_result_records TO {quoted}")
                )
            statement = {
                "UPDATE": "UPDATE source_result_records SET kind='select' WHERE false",
                "DELETE": "DELETE FROM source_result_records WHERE false",
                "TRUNCATE": "TRUNCATE source_result_records",
            }[operation]
            with pytest.raises(DBAPIError, match="source mappings are immutable"):
                async with inputs.reads.begin() as session:
                    await session.execute(text(statement))

    asyncio.run(run())


@pytest.mark.parametrize("change", ["rows", "retention", "ciphertext"])
def test_native_result_frame_and_retention_cannot_exceed_bounds(monkeypatch, change):
    async def run():
        async with result_writer(monkeypatch) as (fixture, writer, result, _):
            f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
            await writer.create(f.identity(), lease, reservation.id, result)
            async with async_sessionmaker(f.engine).begin() as session:
                row = await session.get(SourceResultRecord, reservation.id)
                values = {c.name: getattr(row, c.name) for c in row.__table__.columns}
            if change == "rows":
                values["row_count"] = values["row_limit"] + 1
                constraint = "count"
            elif change == "retention":
                values["retain_until"] = values["created_at"] + timedelta(hours=1, microseconds=1)
                constraint = "retention"
            else:
                values["ciphertext"] = b"A" * 131089
                constraint = "ciphertext"
            with pytest.raises(DBAPIError, match="ck_source_result_" + constraint):
                async with inputs.reads.begin() as session:
                    await set_tenant_context(session, f.organizations[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id',:owner,true)"),
                        {"owner": str(f.memberships[0])},
                    )
                    session.add(SourceResultRecord(**values))
                    await session.flush()

    asyncio.run(run())


def test_result_metadata_rls_is_exact_owner_and_tenant(monkeypatch):
    async def run():
        async with result_writer(monkeypatch) as (fixture, writer, result, _):
            f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
            await writer.create(f.identity(), lease, reservation.id, result)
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
                            select(func.count(SourceResultRecord.id)).where(
                                SourceResultRecord.id == reservation.id
                            )
                        )
                        == expected
                    )

    asyncio.run(run())
