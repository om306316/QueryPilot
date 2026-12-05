import asyncio
from contextlib import asynccontextmanager
from datetime import timedelta
from decimal import Decimal

import pytest
from pydantic import SecretBytes
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from ai_engine.sql.explain import EstimatePolicy
from backend.app.connectors.credentials import CredentialProtectionError
from backend.app.models import SourceSelectCredentialResolution, SourceSelectIssuedEffect
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.source_probe_effects import SourceProbeAction
from backend.app.security.source_probe_observations import SourceProbeObservationProtectionError
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services import source_select_credentials
from backend.app.services.source_select_credentials import (
    SourceSelectCredentialAlreadyResolved,
    SourceSelectCredentialResolver,
)
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_source_select_effects_postgres import select_ledger

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


@asynccontextmanager
async def select_credentials(monkeypatch, *, issued=True, cost=1):
    async with select_ledger(monkeypatch, cost=cost) as (fixture, ledger, _):
        f, inputs, _, lease, _, _, reservation, driver, _, _ = fixture
        if issued:
            await ledger.mark_issued(f.identity(), lease, reservation.id)
        async with inputs.reads.begin() as session:
            role = await session.scalar(text("SELECT current_user"))
        quoted = f.engine.dialect.identifier_preparer.quote(role)
        async with async_sessionmaker(f.engine).begin() as session:
            await session.execute(
                text(f"GRANT SELECT,INSERT ON source_select_credential_resolutions TO {quoted}")
            )
        resolver = SourceSelectCredentialResolver(
            inputs.reads,
            ledger._costs,
            ledger._plans,
            ledger._mappings,
            driver._credentials._decryptor,
            allowed_endpoints=frozenset({("db.example.com", 5432)}),
        )
        yield fixture, resolver


async def count(f, select_id):
    async with async_sessionmaker(f.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(SourceSelectCredentialResolution)
            .where(SourceSelectCredentialResolution.id == select_id)
        )


@pytest.mark.parametrize("cost", [1, 15000])
def test_select_credential_release_is_separate_one_time_and_never_dispatches(monkeypatch, cost):
    async def run():
        async with select_credentials(monkeypatch, cost=cost) as (fixture, resolver):
            f, inputs, jobs, lease, _, _, reservation, _, transports, probe = fixture
            counting = resolver._decryptor._unwrapper
            assert counting.calls == 1
            result = await resolver.resolve(f.identity(), lease, reservation.id)
            assert counting.calls == 2 and await count(f, reservation.id) == 1
            assert result.select_id == reservation.id
            assert result.credentials.username.get_secret_value() == result.row_scope.reader_role
            assert result.credentials.password.get_secret_value() not in repr(result)
            assert str(result.row_scope.tenant_value) not in repr(result)
            assert len(transports) == probe.await_count == 1
            assert (await jobs.get(f.identity(), lease.job_id)).status == "running"
            async with async_sessionmaker(f.engine).begin() as session:
                issued = await session.get(SourceSelectIssuedEffect, reservation.id)
                resolved = await session.get(SourceSelectCredentialResolution, reservation.id)
                assert resolved.expires_at == issued.expires_at == result.expires_at
                assert resolved.sql_sha256 == issued.sql_sha256
                assert resolved.row_limit == issued.row_limit and resolved.kind == "select"
            meta_calls = inputs.unwrapper.calls
            with pytest.raises(SourceSelectCredentialAlreadyResolved):
                await resolver.resolve(f.identity(), lease, reservation.id)
            assert counting.calls == 2 and inputs.unwrapper.calls == meta_calls

    asyncio.run(run())


@pytest.mark.parametrize("change", ["foreign", "cancel", "mapping", "missing", "expired", "policy"])
def test_current_select_authority_precedes_source_credential_unwrap(monkeypatch, change):
    async def run():
        async with select_credentials(monkeypatch, issued=change != "missing") as (
            fixture,
            resolver,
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

                monkeypatch.setattr(source_select_credentials, "database_clock", expired_clock)
            elif change == "policy":
                resolver._costs._policy = EstimatePolicy(
                    soft_total_cost=Decimal("0.1"), hard_total_cost=Decimal("0.5")
                )
            calls = resolver._decryptor._unwrapper.calls
            expected_error = (
                SourceProbeObservationProtectionError
                if change == "policy"
                else (AccessDenied, StaleJobLease)
            )
            with pytest.raises(expected_error):
                await resolver.resolve(identity, lease, reservation.id)
            assert resolver._decryptor._unwrapper.calls == calls
            assert await count(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("change", ["mapping", "policy"])
def test_revocation_during_unwrap_never_releases_select_credentials(monkeypatch, change):
    async def run():
        async with select_credentials(monkeypatch) as (fixture, resolver):
            f, _, _, lease, mapping, revoker, reservation, _, _, _ = fixture
            original = resolver._decryptor.decrypt

            async def revoked_after_unwrap(*args, **kwargs):
                plaintext = await original(*args, **kwargs)
                if change == "mapping":
                    await revoker.revoke(f.identity(), mapping.id)
                else:
                    resolver._costs._policy = EstimatePolicy(
                        soft_total_cost=Decimal("0.1"), hard_total_cost=Decimal("0.5")
                    )
                return plaintext

            monkeypatch.setattr(resolver._decryptor, "decrypt", revoked_after_unwrap)
            with pytest.raises(AccessDenied):
                await resolver.resolve(f.identity(), lease, reservation.id)
            assert await count(f, reservation.id) == 0

    asyncio.run(run())


def test_wrong_reader_role_cannot_release_select_credentials(monkeypatch):
    async def run():
        async with select_credentials(monkeypatch) as (fixture, resolver):
            f, _, _, lease, _, _, reservation, _, _, _ = fixture

            async def wrong_role(*args, **kwargs):
                return SecretBytes(b'{"username":"wrong_reader","password":"synthetic-only"}')

            monkeypatch.setattr(resolver._decryptor, "decrypt", wrong_role)
            with pytest.raises(CredentialProtectionError):
                await resolver.resolve(f.identity(), lease, reservation.id)
            assert await count(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("deferred", [False, True])
def test_select_credential_audit_failure_prevents_receipt_and_consumption(monkeypatch, deferred):
    async def run():
        async with select_credentials(monkeypatch) as (fixture, resolver):
            f, _, _, lease, _, _, reservation, _, _, _ = fixture
            if deferred:
                async with deferred_audit_failure(f, SourceProbeAction.SELECT_CREDENTIAL_RESOLVED):
                    with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                        await resolver.resolve(f.identity(), lease, reservation.id)
            else:
                original = AuditRepository.record

                async def reject(self, action, *args, **kwargs):
                    if action == SourceProbeAction.SELECT_CREDENTIAL_RESOLVED:
                        raise RuntimeError("synthetic SELECT credential audit rejection")
                    return await original(self, action, *args, **kwargs)

                monkeypatch.setattr(AuditRepository, "record", reject)
                with pytest.raises(
                    RuntimeError, match="synthetic SELECT credential audit rejection"
                ):
                    await resolver.resolve(f.identity(), lease, reservation.id)
            assert await count(f, reservation.id) == 0

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["UPDATE", "DELETE", "TRUNCATE"])
def test_select_credential_resolutions_are_immutable(monkeypatch, operation):
    async def run():
        async with select_credentials(monkeypatch) as (fixture, resolver):
            f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
            await resolver.resolve(f.identity(), lease, reservation.id)
            async with inputs.reads.begin() as session:
                role = await session.scalar(text("SELECT current_user"))
            quoted = f.engine.dialect.identifier_preparer.quote(role)
            async with async_sessionmaker(f.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE,DELETE,TRUNCATE ON source_select_credential_resolutions, "
                        "source_result_records "
                        f"TO {quoted}"
                    )
                )
            statement = {
                "UPDATE": "UPDATE source_select_credential_resolutions SET kind=kind WHERE false",
                "DELETE": "DELETE FROM source_select_credential_resolutions WHERE false",
                "TRUNCATE": "TRUNCATE source_select_credential_resolutions, source_result_records",
            }[operation]
            with pytest.raises(DBAPIError, match="source mappings are immutable"):
                async with inputs.reads.begin() as session:
                    await session.execute(text(statement))

    asyncio.run(run())


@pytest.mark.parametrize("change", ["rows", "credential", "index", "deadline", "sql"])
def test_native_select_resolution_requires_exact_issued_binding(monkeypatch, change):
    async def run():
        async with select_credentials(monkeypatch) as (fixture, resolver):
            f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
            await resolver.resolve(f.identity(), lease, reservation.id)
            async with async_sessionmaker(f.engine).begin() as session:
                row = await session.get(SourceSelectCredentialResolution, reservation.id)
                values = {c.name: getattr(row, c.name) for c in row.__table__.columns}
            if change == "rows":
                values["row_limit"] = 1 if values["row_limit"] != 1 else 2
            elif change == "credential":
                values["credential_version_id"] = f.organizations[1]
            elif change == "index":
                values["statement_index"] = 1
            elif change == "deadline":
                values["expires_at"] += timedelta(milliseconds=1)
            else:
                values["sql_sha256"] = "0" * 64
            with pytest.raises(
                DBAPIError,
                match=(
                    "credential resolution requires current exact issued SELECT"
                    "|SELECT issuance requires exact current cost authorization"
                ),
            ):
                async with inputs.reads.begin() as session:
                    await set_tenant_context(session, f.organizations[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id',:owner,true)"),
                        {"owner": str(f.memberships[0])},
                    )
                    session.add(SourceSelectCredentialResolution(**values))
                    await session.flush()

    asyncio.run(run())


def test_select_credential_rls_is_exact_owner_and_tenant(monkeypatch):
    async def run():
        async with select_credentials(monkeypatch) as (fixture, resolver):
            f, inputs, _, lease, _, _, reservation, _, _, _ = fixture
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
                            text("SELECT set_config('querypilot.question_owner_id',:owner,true)"),
                            {"owner": str(owner)},
                        )
                    assert (
                        await session.scalar(
                            select(func.count())
                            .select_from(SourceSelectCredentialResolution)
                            .where(SourceSelectCredentialResolution.id == reservation.id)
                        )
                        == expected
                    )

    asyncio.run(run())
