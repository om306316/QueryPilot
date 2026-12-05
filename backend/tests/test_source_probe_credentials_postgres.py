import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from datetime import timedelta
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.connectors.credentials import CredentialDecryptor, CredentialProtectionError
from backend.app.connectors.network import SourceNetworkDenied
from backend.app.models import AuditEvent, SourceProbeCredentialResolution, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.source_policy import SourceScope, SourceUnavailable
from backend.app.security.source_probe_effects import (
    SourceProbeAction,
    SourceProbeCredentialAlreadyResolved,
)
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.source_credentials import PostgresCredentials
from backend.app.services.source_grants import SourceGrantService
from backend.app.services.source_probe_credentials import SourceProbeCredentialResolver
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_questions_postgres import CountingUnwrapper
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_source_probe_effects_postgres import probes
from backend.tests.test_source_store_postgres import registration, store

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


@asynccontextmanager
async def credentials(monkeypatch, *, issued=True):
    stores = []

    @asynccontextmanager
    async def capture_store(fixture):
        async with store(fixture) as services:
            stores.append(services)
            yield services

    monkeypatch.setattr("backend.tests.test_semantic_metrics_postgres.store", capture_store)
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
        async with inputs.reads.begin() as session:
            role = await session.scalar(text("SELECT current_user"))
        quoted = f.engine.dialect.identifier_preparer.quote(role)
        async with async_sessionmaker(f.engine).begin() as session:
            await session.execute(
                text(f"GRANT SELECT,INSERT ON source_probe_credential_resolutions TO {quoted}")
            )
            await session.execute(text(f"GRANT SELECT ON credential_versions TO {quoted}"))
        counting = CountingUnwrapper(stores[0].decryptor._unwrapper)
        decryptor = CredentialDecryptor(counting)
        resolver = SourceProbeCredentialResolver(
            inputs.reads,
            ledger._plans,
            ledger._mappings,
            decryptor,
            allowed_endpoints=frozenset({("db.example.com", 5432)}),
        )
        if issued:
            await ledger.mark_issued(f.identity(), lease, reservation.id)
        yield f, inputs, jobs, lease, mapping, revoker, reservation, resolver, counting, stores[0]


def test_exact_probe_credentials_are_released_once_only_after_durable_audit(monkeypatch):
    async def run():
        async with credentials(monkeypatch) as (
            f,
            inputs,
            jobs,
            lease,
            _,
            _,
            reservation,
            resolver,
            counting,
            _,
        ):
            result = await resolver.resolve(f.identity(), lease, reservation.id)
            assert result.credentials == registration().credentials
            assert result.credentials.username.get_secret_value() == result.row_scope.reader_role
            assert (result.host, result.port, result.database_name) == (
                "db.example.com",
                5432,
                "synthetic",
            )
            assert result.expires_at <= reservation.expires_at
            assert counting.calls == 1
            assert result.credentials.password.get_secret_value() not in repr(result)
            assert str(result.row_scope.tenant_value) not in repr(result)
            assert (await jobs.get(f.identity(), lease.job_id)).status == "running"
            meta_calls = inputs.unwrapper.calls
            with pytest.raises(SourceProbeCredentialAlreadyResolved):
                await resolver.resolve(f.identity(), lease, reservation.id)
            assert counting.calls == 1 and inputs.unwrapper.calls == meta_calls
            async with inputs.reads.begin() as session:
                await load_question_owner(session, f.identity())
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(SourceProbeCredentialResolution)
                        .where(SourceProbeCredentialResolution.id == reservation.id)
                    )
                    == 1
                )
            async with async_sessionmaker(f.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(AuditEvent)
                        .where(
                            AuditEvent.action == SourceProbeAction.CREDENTIAL_RESOLVED,
                            AuditEvent.resource_id == reservation.id,
                        )
                    )
                    == 1
                )
            with pytest.raises(DBAPIError):
                async with inputs.writes.begin() as session:
                    await session.execute(select(SourceProbeCredentialResolution.id))

    asyncio.run(run())


@pytest.mark.parametrize(
    "change", ["foreign", "cancel", "mapping", "unissued", "endpoint", "lease", "query", "rotate"]
)
def test_current_authority_denial_precedes_all_key_unwrap(monkeypatch, change):
    async def run():
        async with credentials(monkeypatch, issued=change != "unissued") as (
            f,
            inputs,
            jobs,
            lease,
            mapping,
            revoker,
            reservation,
            resolver,
            counting,
            source_store,
        ):
            identity = f.identity()
            if change == "foreign":
                identity = f.identity(1)
            elif change == "cancel":
                await jobs.cancel(identity, lease.job_id)
            elif change == "mapping":
                await revoker.revoke(identity, mapping.id)
            elif change == "endpoint":
                resolver._allowed_endpoints = frozenset()
            elif change == "lease":
                lease = replace(lease, token=uuid4())
            elif change == "query":
                await SourceGrantService(inputs.writes).change(
                    identity,
                    mapping.source_id,
                    f.memberships[0],
                    SourceScope.QUERY_EXECUTE,
                    enabled=False,
                    expected_revision=1,
                    expected_membership_revision=1,
                    expected_source_revision=1,
                )
            elif change == "rotate":
                await source_store.service.rotate(
                    identity,
                    mapping.source_id,
                    registration().credentials,
                    expected_revision=1,
                )
            calls = inputs.unwrapper.calls
            with pytest.raises(
                (AccessDenied, StaleJobLease, SourceUnavailable, SourceNetworkDenied)
            ):
                await resolver.resolve(identity, lease, reservation.id)
            assert counting.calls == 0 and inputs.unwrapper.calls == calls

    asyncio.run(run())


def test_attested_reader_mismatch_never_records_a_resolution(monkeypatch):
    async def run():
        async with credentials(monkeypatch) as (f, _, _, lease, _, _, reservation, resolver, _, _):
            wrong = PostgresCredentials(username="different_reader", password="synthetic")
            monkeypatch.setattr(
                resolver._decryptor, "decrypt", AsyncMock(return_value=wrong.plaintext())
            )
            with pytest.raises(CredentialProtectionError):
                await resolver.resolve(f.identity(), lease, reservation.id)
            async with async_sessionmaker(f.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(SourceProbeCredentialResolution)
                        .where(SourceProbeCredentialResolution.id == reservation.id)
                    )
                    == 0
                )

    asyncio.run(run())


def test_authority_change_after_credential_unwrap_prevents_secret_release(monkeypatch):
    async def run():
        async with credentials(monkeypatch) as (
            f,
            _,
            _,
            lease,
            _,
            _,
            reservation,
            resolver,
            counting,
            _,
        ):
            original = resolver._decryptor.decrypt

            async def revoked_after_unwrap(envelope, context):
                value = await original(envelope, context)
                async with async_sessionmaker(f.engine).begin() as session:
                    await session.execute(
                        update(User)
                        .where(User.id == f.users[0])
                        .values(auth_revision=User.auth_revision + 1)
                    )
                return value

            monkeypatch.setattr(resolver._decryptor, "decrypt", revoked_after_unwrap)
            with pytest.raises(AccessDenied):
                await resolver.resolve(f.identity(), lease, reservation.id)
            assert counting.calls == 1
            async with async_sessionmaker(f.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(SourceProbeCredentialResolution)
                        .where(SourceProbeCredentialResolution.id == reservation.id)
                    )
                    == 0
                )

    asyncio.run(run())


def test_resolution_audit_failure_rolls_back_without_releasing_credentials(monkeypatch):
    async def run():
        async with credentials(monkeypatch) as (
            f,
            _,
            _,
            lease,
            _,
            _,
            reservation,
            resolver,
            counting,
            _,
        ):
            original = AuditRepository.record

            async def fail_resolution_audit(self, action, *args, **kwargs):
                if action == SourceProbeAction.CREDENTIAL_RESOLVED:
                    raise RuntimeError("synthetic audit rejection")
                return await original(self, action, *args, **kwargs)

            monkeypatch.setattr(AuditRepository, "record", fail_resolution_audit)
            with pytest.raises(RuntimeError, match="synthetic audit rejection"):
                await resolver.resolve(f.identity(), lease, reservation.id)
            assert counting.calls == 1
            async with async_sessionmaker(f.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(SourceProbeCredentialResolution)
                        .where(SourceProbeCredentialResolution.id == reservation.id)
                    )
                    == 0
                )

    asyncio.run(run())


def test_deferred_audit_commit_failure_prevents_secret_release(monkeypatch):
    async def run():
        async with credentials(monkeypatch) as (
            f,
            _,
            _,
            lease,
            _,
            _,
            reservation,
            resolver,
            counting,
            _,
        ):
            async with deferred_audit_failure(f, SourceProbeAction.CREDENTIAL_RESOLVED):
                with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                    await resolver.resolve(f.identity(), lease, reservation.id)
            assert counting.calls == 1
            async with async_sessionmaker(f.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(SourceProbeCredentialResolution)
                        .where(SourceProbeCredentialResolution.id == reservation.id)
                    )
                    == 0
                )

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["UPDATE", "DELETE", "TRUNCATE"])
def test_resolution_is_immutable_under_privileged_mutation_grants(monkeypatch, operation):
    async def run():
        async with credentials(monkeypatch) as (
            f,
            inputs,
            _,
            lease,
            _,
            _,
            reservation,
            resolver,
            _,
            _,
        ):
            await resolver.resolve(f.identity(), lease, reservation.id)
            async with inputs.reads.begin() as session:
                role = await session.scalar(text("SELECT current_user"))
            quoted = f.engine.dialect.identifier_preparer.quote(role)
            async with async_sessionmaker(f.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE,DELETE,TRUNCATE ON source_probe_credential_resolutions, "
                        "source_probe_estimate_records, source_probe_driver_observations, "
                        "source_cost_authorizations, source_select_issued_effects, "
                        "source_select_credential_resolutions, source_result_records "
                        f"TO {quoted}"
                    )
                )
            statement = {
                "UPDATE": "UPDATE source_probe_credential_resolutions SET kind=kind WHERE false",
                "DELETE": "DELETE FROM source_probe_credential_resolutions WHERE false",
                "TRUNCATE": "TRUNCATE source_probe_credential_resolutions, "
                "source_probe_estimate_records, source_probe_driver_observations, "
                "source_cost_authorizations, source_select_issued_effects, "
                "source_select_credential_resolutions, source_result_records",
            }[operation]
            with pytest.raises(DBAPIError, match="source mappings are immutable"):
                async with inputs.reads.begin() as session:
                    await session.execute(text(statement))

    asyncio.run(run())


def test_resolution_requires_exact_native_owner_and_tenant_context(monkeypatch):
    async def run():
        async with credentials(monkeypatch) as (
            f,
            inputs,
            _,
            lease,
            _,
            _,
            reservation,
            resolver,
            _,
            _,
        ):
            await resolver.resolve(f.identity(), lease, reservation.id)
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
                            select(func.count()).select_from(SourceProbeCredentialResolution)
                        )
                        == expected
                    )

    asyncio.run(run())


@pytest.mark.parametrize("change", ["credential", "expiry", "index"])
def test_native_resolution_guard_rejects_forged_probe_pins(monkeypatch, change):
    async def run():
        async with credentials(monkeypatch) as (f, inputs, _, _, _, _, reservation, _, _, _):
            async with inputs.reads.begin() as session:
                await load_question_owner(session, f.identity())
                row = (
                    (
                        await session.execute(
                            text(
                                "SELECT p.*, m.credential_version_id "
                                "FROM source_probe_issued_effects p "
                                "JOIN metric_plan_records m ON m.id=p.plan_id WHERE p.id=:id"
                            ),
                            {"id": reservation.id},
                        )
                    )
                    .mappings()
                    .one()
                )
                values = dict(row)
            if change == "credential":
                values["credential_version_id"] = uuid4()
            elif change == "expiry":
                values["expires_at"] += timedelta(seconds=1)
            else:
                values["statement_index"] += 1
            with pytest.raises(DBAPIError, match="current exact issued probe"):
                async with inputs.reads.begin() as session:
                    await load_question_owner(session, f.identity())
                    session.add(SourceProbeCredentialResolution(**values))

    asyncio.run(run())
