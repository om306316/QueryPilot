import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import timedelta
from decimal import Decimal
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.sql.explain import EstimatePolicy, assess_postgres_explain
from backend.app.connectors.credentials import (
    CredentialDecryptor,
    CredentialEncryptor,
    CredentialEnvelope,
)
from backend.app.models import AuditEvent, SourceProbeEstimateRecord, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.source_probe_effects import SourceProbeAction
from backend.app.security.source_probe_observations import (
    SourceProbeEstimateDecryptor,
    SourceProbeEstimateEncryptor,
    SourceProbeObservationProtectionError,
)
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.source_probe_estimates import (
    SourceProbeEstimateAlreadyStored,
    SourceProbeEstimateReader,
    SourceProbeEstimateWriter,
    estimate_record_context,
)
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_source_probe_credentials_postgres import credentials

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


def assessment():
    return assess_postgres_explain(
        b'[{"Plan":{"Node Type":"Seq Scan","Total Cost":1.0,"Plan Rows":32,"Plan Width":8}}]'
    )


@asynccontextmanager
async def estimates(monkeypatch, *, resolved=True):
    async with credentials(monkeypatch) as (
        f,
        inputs,
        jobs,
        lease,
        mapping,
        revoker,
        reservation,
        resolver,
        _,
        _,
    ):
        async with inputs.reads.begin() as session:
            role = await session.scalar(text("SELECT current_user"))
        quoted = f.engine.dialect.identifier_preparer.quote(role)
        async with async_sessionmaker(f.engine).begin() as session:
            await session.execute(
                text(
                    "GRANT SELECT (id,organization_id,creator_membership_id) "
                    f"ON source_probe_estimate_records TO {quoted}"
                )
            )
            await session.execute(
                text(f"GRANT INSERT ON source_probe_estimate_records TO {quoted}")
            )
        if resolved:
            await resolver.resolve(f.identity(), lease, reservation.id)
        writer = SourceProbeEstimateWriter(
            inputs.reads,
            resolver._plans,
            resolver._mappings,
            SourceProbeEstimateEncryptor(CredentialEncryptor(inputs.unwrapper.keys)),
        )
        yield f, inputs, jobs, lease, mapping, revoker, reservation, writer


def test_estimate_staging_is_unique_protected_and_never_claims_driver_evidence(monkeypatch):
    async def run():
        async with estimates(monkeypatch) as (f, inputs, jobs, lease, _, _, reservation, writer):
            receipt = await writer.create(f.identity(), lease, reservation.id, assessment())
            assert receipt.status == "requires_current_driver_evidence_and_cost_gate"
            assert (receipt.retain_until - receipt.created_at).total_seconds() == 3600
            assert (await jobs.get(f.identity(), lease.job_id)).status == "running"
            calls = inputs.unwrapper.calls
            with pytest.raises(SourceProbeEstimateAlreadyStored):
                await writer.create(f.identity(), lease, reservation.id, assessment())
            assert inputs.unwrapper.calls == calls
            with pytest.raises(DBAPIError):
                async with inputs.reads.begin() as session:
                    await load_question_owner(session, f.identity())
                    await session.execute(select(SourceProbeEstimateRecord.ciphertext))
            async with async_sessionmaker(f.engine).begin() as session:
                record = await session.get(SourceProbeEstimateRecord, receipt.id)
                assert record is not None
                restored = await SourceProbeEstimateDecryptor(
                    CredentialDecryptor(inputs.unwrapper.keys)
                ).decrypt(
                    CredentialEnvelope(
                        record.key_id,
                        record.wrapped_key,
                        record.nonce,
                        record.ciphertext,
                        record.envelope_version,
                    ),
                    estimate_record_context(record),
                )
                assert restored.assessment == assessment()
                assert restored.sql_sha256 == record.sql_sha256
                assert record.expires_at <= reservation.expires_at

    asyncio.run(run())


@asynccontextmanager
async def readable_estimates(monkeypatch):
    async with estimates(monkeypatch) as fixture:
        f, inputs, _, lease, _, _, reservation, writer = fixture
        receipt = await writer.create(f.identity(), lease, reservation.id, assessment())
        async with inputs.reads.begin() as session:
            role = await session.scalar(text("SELECT current_user"))
        quoted = f.engine.dialect.identifier_preparer.quote(role)
        async with async_sessionmaker(f.engine).begin() as session:
            await session.execute(
                text(f"GRANT SELECT ON source_probe_estimate_records TO {quoted}")
            )
        reader = SourceProbeEstimateReader(
            inputs.reads,
            writer._plans,
            writer._mappings,
            SourceProbeEstimateDecryptor(CredentialDecryptor(inputs.unwrapper.keys)),
        )
        decrypt = AsyncMock(wraps=reader._decryptor.decrypt)
        monkeypatch.setattr(reader._decryptor, "decrypt", decrypt)
        yield fixture, receipt, reader, decrypt


def test_retained_estimate_read_is_audited_and_not_dispatch_authority(monkeypatch):
    async def run():
        async with readable_estimates(monkeypatch) as (fixture, receipt, reader, decrypt):
            f, _, _, lease, _, _, reservation, _ = fixture
            clock = AsyncMock(return_value=reservation.expires_at + timedelta(seconds=1))
            monkeypatch.setattr("backend.app.services.source_probe_estimates.database_clock", clock)
            result = await reader.read(f.identity(), lease, receipt.id)
            assert result.payload.assessment == assessment()
            assert result.status == "requires_current_driver_evidence_and_cost_gate"
            assert "assessment" not in repr(result)
            assert decrypt.await_count == 1
            async with async_sessionmaker(f.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(AuditEvent)
                        .where(
                            AuditEvent.action == SourceProbeAction.ESTIMATE_READ,
                            AuditEvent.resource_id == receipt.id,
                        )
                    )
                    == 1
                )

    asyncio.run(run())


@pytest.mark.parametrize("change", ["foreign", "cancel", "mapping", "lease", "retention"])
def test_unavailable_estimates_deny_before_any_protected_read(monkeypatch, change):
    async def run():
        async with readable_estimates(monkeypatch) as (fixture, receipt, reader, decrypt):
            f, inputs, jobs, lease, mapping, revoker, _, _ = fixture
            identity = f.identity()
            if change == "foreign":
                identity = f.identity(1)
            elif change == "cancel":
                await jobs.cancel(identity, lease.job_id)
            elif change == "mapping":
                await revoker.revoke(identity, mapping.id)
            elif change == "lease":
                lease = replace(lease, token=uuid4())
            else:
                monkeypatch.setattr(
                    "backend.app.services.source_probe_estimates.database_clock",
                    AsyncMock(return_value=receipt.retain_until),
                )
            calls = inputs.unwrapper.calls
            with pytest.raises((AccessDenied, StaleJobLease)):
                await reader.read(identity, lease, receipt.id)
            assert decrypt.await_count == 0
            assert inputs.unwrapper.calls == calls

    asyncio.run(run())


@pytest.mark.parametrize("change", ["user", "mapping", "retention"])
def test_current_authority_and_retention_rechecked_after_estimate_unwrap(monkeypatch, change):
    async def run():
        async with readable_estimates(monkeypatch) as (fixture, receipt, reader, decrypt):
            f, _, _, lease, mapping, revoker, _, _ = fixture
            original = decrypt

            async def invalidate_after_unwrap(*args):
                payload = await original(*args)
                if change == "user":
                    async with async_sessionmaker(f.engine).begin() as session:
                        await session.execute(
                            update(User)
                            .where(User.id == f.users[0])
                            .values(auth_revision=User.auth_revision + 1)
                        )
                elif change == "mapping":
                    await revoker.revoke(f.identity(), mapping.id)
                else:
                    monkeypatch.setattr(
                        "backend.app.services.source_probe_estimates.database_clock",
                        AsyncMock(return_value=receipt.retain_until),
                    )
                return payload

            monkeypatch.setattr(reader._decryptor, "decrypt", invalidate_after_unwrap)
            with pytest.raises(AccessDenied):
                await reader.read(f.identity(), lease, receipt.id)
            assert original.await_count == 1
            async with async_sessionmaker(f.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(AuditEvent)
                        .where(
                            AuditEvent.action == SourceProbeAction.ESTIMATE_READ,
                            AuditEvent.resource_id == receipt.id,
                        )
                    )
                    == 0
                )

    asyncio.run(run())


@pytest.mark.parametrize("deferred", [False, True])
def test_read_audit_failure_does_not_release_staged_estimate(monkeypatch, deferred):
    async def run():
        async with readable_estimates(monkeypatch) as (fixture, receipt, reader, _):
            f, _, _, lease, _, _, _, _ = fixture
            if deferred:
                async with deferred_audit_failure(f, SourceProbeAction.ESTIMATE_READ):
                    with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                        await reader.read(f.identity(), lease, receipt.id)
            else:
                original = AuditRepository.record

                async def fail_read(self, action, *args, **kwargs):
                    if action == SourceProbeAction.ESTIMATE_READ:
                        raise RuntimeError("synthetic estimate read audit rejection")
                    return await original(self, action, *args, **kwargs)

                monkeypatch.setattr(AuditRepository, "record", fail_read)
                with pytest.raises(RuntimeError, match="synthetic estimate read audit rejection"):
                    await reader.read(f.identity(), lease, receipt.id)

    asyncio.run(run())


@pytest.mark.parametrize("change", ["timeout", "sql"])
def test_estimate_unwrap_failure_or_sql_mismatch_never_releases_payload(monkeypatch, change):
    async def run():
        async with readable_estimates(monkeypatch) as (fixture, receipt, reader, decrypt):
            f, _, _, lease, _, _, _, _ = fixture

            async def invalid_unwrap(*args):
                if change == "timeout":
                    raise TimeoutError
                payload = await decrypt(*args)
                return payload.model_copy(update={"sql_sha256": "0" * 64})

            monkeypatch.setattr(reader._decryptor, "decrypt", invalid_unwrap)
            with pytest.raises(SourceProbeObservationProtectionError):
                await reader.read(f.identity(), lease, receipt.id)

    asyncio.run(run())


@pytest.mark.parametrize("change", ["foreign", "cancel", "mapping", "unresolved", "policy"])
def test_stale_or_unapproved_estimates_deny_before_any_plan_mapping_unwrap(monkeypatch, change):
    async def run():
        async with estimates(monkeypatch, resolved=change != "unresolved") as (
            f,
            inputs,
            jobs,
            lease,
            mapping,
            revoker,
            reservation,
            writer,
        ):
            identity, observed = f.identity(), assessment()
            if change == "foreign":
                identity = f.identity(1)
            elif change == "cancel":
                await jobs.cancel(identity, lease.job_id)
            elif change == "mapping":
                await revoker.revoke(identity, mapping.id)
            elif change == "policy":
                observed = replace(
                    observed,
                    policy=EstimatePolicy(
                        soft_total_cost=Decimal("20000"), hard_total_cost=Decimal("200000")
                    ),
                )
            calls = inputs.unwrapper.calls
            with pytest.raises(
                (AccessDenied, StaleJobLease, SourceProbeObservationProtectionError)
            ):
                await writer.create(identity, lease, reservation.id, observed)
            assert inputs.unwrapper.calls == calls

    asyncio.run(run())


def test_user_revocation_after_wrap_prevents_estimate_persistence(monkeypatch):
    async def run():
        async with estimates(monkeypatch) as (f, _, _, lease, _, _, reservation, writer):
            original = writer._encryptor.encrypt

            async def revoke_after_wrap(payload, context):
                envelope = await original(payload, context)
                async with async_sessionmaker(f.engine).begin() as session:
                    await session.execute(
                        update(User)
                        .where(User.id == f.users[0])
                        .values(auth_revision=User.auth_revision + 1)
                    )
                return envelope

            monkeypatch.setattr(writer._encryptor, "encrypt", revoke_after_wrap)
            with pytest.raises(AccessDenied):
                await writer.create(f.identity(), lease, reservation.id, assessment())
            async with async_sessionmaker(f.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(SourceProbeEstimateRecord)
                        .where(SourceProbeEstimateRecord.id == reservation.id)
                    )
                    == 0
                )

    asyncio.run(run())


@pytest.mark.parametrize("deferred", [False, True])
def test_failed_estimate_audit_never_commits_staged_evidence(monkeypatch, deferred):
    async def run():
        async with estimates(monkeypatch) as (f, _, _, lease, _, _, reservation, writer):
            if deferred:
                async with deferred_audit_failure(f, SourceProbeAction.ESTIMATE_STAGED):
                    with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                        await writer.create(f.identity(), lease, reservation.id, assessment())
            else:
                original = AuditRepository.record

                async def fail_staging(self, action, *args, **kwargs):
                    if action == SourceProbeAction.ESTIMATE_STAGED:
                        raise RuntimeError("synthetic staging audit rejection")
                    return await original(self, action, *args, **kwargs)

                monkeypatch.setattr(AuditRepository, "record", fail_staging)
                with pytest.raises(RuntimeError, match="synthetic staging audit rejection"):
                    await writer.create(f.identity(), lease, reservation.id, assessment())
            async with async_sessionmaker(f.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(SourceProbeEstimateRecord)
                        .where(SourceProbeEstimateRecord.id == reservation.id)
                    )
                    == 0
                )

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["UPDATE", "DELETE", "TRUNCATE"])
def test_estimate_records_are_immutable_even_with_mutation_privileges(monkeypatch, operation):
    async def run():
        async with estimates(monkeypatch) as (f, inputs, _, lease, _, _, reservation, writer):
            await writer.create(f.identity(), lease, reservation.id, assessment())
            async with inputs.reads.begin() as session:
                role = await session.scalar(text("SELECT current_user"))
            quoted = f.engine.dialect.identifier_preparer.quote(role)
            async with async_sessionmaker(f.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE,DELETE,TRUNCATE ON source_probe_estimate_records, "
                        "source_probe_driver_observations, source_cost_authorizations, "
                        "source_select_issued_effects, "
                        f"source_select_credential_resolutions, source_result_records TO {quoted}"
                    )
                )
                await session.execute(
                    text(f"GRANT SELECT (kind) ON source_probe_estimate_records TO {quoted}")
                )
            statement = {
                "UPDATE": "UPDATE source_probe_estimate_records SET kind=kind WHERE false",
                "DELETE": "DELETE FROM source_probe_estimate_records WHERE false",
                "TRUNCATE": (
                    "TRUNCATE source_probe_estimate_records, source_probe_driver_observations, "
                    "source_cost_authorizations, source_select_issued_effects, "
                    "source_select_credential_resolutions, source_result_records"
                ),
            }[operation]
            with pytest.raises(DBAPIError, match="source mappings are immutable"):
                async with inputs.reads.begin() as session:
                    await session.execute(text(statement))

    asyncio.run(run())


def test_staged_estimate_metadata_rls_requires_exact_owner_and_tenant(monkeypatch):
    async def run():
        async with estimates(monkeypatch) as (f, inputs, _, lease, _, _, reservation, writer):
            await writer.create(f.identity(), lease, reservation.id, assessment())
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
                            text("SELECT set_config('querypilot.question_owner_id', :owner, true)"),
                            {"owner": str(owner)},
                        )
                    assert (
                        await session.scalar(
                            select(func.count()).select_from(SourceProbeEstimateRecord)
                        )
                        == expected
                    )

    asyncio.run(run())


@pytest.mark.parametrize("change", ["catalog", "credential", "index"])
def test_native_estimate_guard_rejects_forged_resolution_pins(monkeypatch, change):
    async def run():
        async with estimates(monkeypatch) as (f, inputs, _, _, _, _, reservation, _):
            async with inputs.reads.begin() as session:
                await load_question_owner(session, f.identity())
                row = (
                    (
                        await session.execute(
                            text(
                                "SELECT r.*,p.catalog_version_id "
                                "FROM source_probe_credential_resolutions r "
                                "JOIN metric_plan_records p ON p.id=r.plan_id WHERE r.id=:id"
                            ),
                            {"id": reservation.id},
                        )
                    )
                    .mappings()
                    .one()
                )
                values = dict(row)
            values.update(
                retain_until=values["created_at"] + timedelta(hours=1),
                sql_sha256="a" * 64,
                key_id="synthetic",
                envelope_version=1,
                nonce=b"x" * 12,
                wrapped_key=b"x",
                ciphertext=b"x" * 17,
            )
            if change == "catalog":
                values["catalog_version_id"] = uuid4()
            elif change == "credential":
                values["credential_version_id"] = uuid4()
            else:
                values["statement_index"] += 1
            with pytest.raises(
                DBAPIError,
                match="(exact current credential resolution|current exact issued probe)",
            ):
                async with inputs.reads.begin() as session:
                    await load_question_owner(session, f.identity())
                    session.add(SourceProbeEstimateRecord(**values))

    asyncio.run(run())
