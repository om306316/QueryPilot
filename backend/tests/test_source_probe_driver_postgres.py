import asyncio
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import uuid4

import psycopg
import pytest
from psycopg import sql
from psycopg.conninfo import make_conninfo
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.connectors.credentials import CredentialEncryptor
from backend.app.connectors.postgres_transport import SourceTransportUnavailable
from backend.app.models import (
    AuditEvent,
    SourceProbeDriverObservation,
    SourceProbeEstimateRecord,
    SourceProbeIssuedEffect,
)
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.source_probe_effects import (
    SourceProbeAction,
    SourceProbeCredentialAlreadyResolved,
)
from backend.app.security.source_probe_observations import SourceProbeEstimateEncryptor
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.source_probe_driver import SourceProbeAttemptUnknown, SourceProbeDriver
from backend.app.services.source_probe_estimates import SourceProbeEstimateWriter
from backend.tests.demo_database import demo_database, demo_dsn
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_analysis_requests_postgres import deferred_audit_failure
from backend.tests.test_source_probe_credentials_postgres import credentials
from backend.tests.test_source_probe_estimates_postgres import assessment

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEDB and CREATEROLE"
)
_TRUSTED_CA = Path(__file__).resolve()


@asynccontextmanager
async def driver_fixture(monkeypatch):
    async with credentials(monkeypatch) as fixture:
        f, inputs, jobs, lease, mapping, revoker, reservation, resolver, _, _ = fixture
        async with inputs.reads.begin() as session:
            role = await session.scalar(text("SELECT current_user"))
        quoted = f.engine.dialect.identifier_preparer.quote(role)
        async with async_sessionmaker(f.engine).begin() as session:
            await session.execute(
                text(f"GRANT SELECT,INSERT ON source_probe_driver_observations TO {quoted}")
            )
            await session.execute(
                text(
                    "GRANT SELECT (id,organization_id,creator_membership_id,job_id,lease_token,"
                    "plan_id,source_id,mapping_id,credential_version_id,catalog_version_id,"
                    "statement_index,sql_sha256,created_at,expires_at,kind) "
                    f"ON source_probe_estimate_records TO {quoted}"
                )
            )
            await session.execute(
                text(f"GRANT INSERT ON source_probe_estimate_records TO {quoted}")
            )
        writer = SourceProbeEstimateWriter(
            inputs.reads,
            resolver._plans,
            resolver._mappings,
            SourceProbeEstimateEncryptor(CredentialEncryptor(inputs.unwrapper.keys)),
        )
        driver = SourceProbeDriver(
            inputs.reads,
            resolver,
            writer,
            allowed_endpoints=frozenset({("db.example.com", 5432)}),
            trusted_ca=_TRUSTED_CA,
        )
        transports = []
        probe = AsyncMock(return_value=assessment())

        @asynccontextmanager
        async def transport(*args, **kwargs):
            transports.append((args, kwargs))
            await kwargs["before_connect"]()
            yield object()

        monkeypatch.setattr(
            "backend.app.services.source_probe_driver.postgres_source_transport", transport
        )
        monkeypatch.setattr(
            "backend.app.services.source_probe_driver.probe_postgres_scoped_statement", probe
        )
        yield f, inputs, jobs, lease, mapping, revoker, reservation, driver, transports, probe


async def observation_count(f, probe_id):
    async with async_sessionmaker(f.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(SourceProbeDriverObservation)
            .where(SourceProbeDriverObservation.id == probe_id)
        )


def test_driver_persists_exact_observation_after_probe_and_never_replays(monkeypatch):
    async def run():
        async with driver_fixture(monkeypatch) as (
            f,
            _,
            jobs,
            lease,
            _,
            _,
            reservation,
            driver,
            transports,
            probe,
        ):
            receipt = await driver.run(f.identity(), lease, reservation.id)
            assert receipt.status == "requires_cost_and_select_gates"
            assert await observation_count(f, reservation.id) == 1
            assert (await jobs.get(f.identity(), lease.job_id)).status == "running"
            assert len(transports) == probe.await_count == 1
            with pytest.raises(SourceProbeCredentialAlreadyResolved):
                await driver.run(f.identity(), lease, reservation.id)
            assert len(transports) == probe.await_count == 1
            async with async_sessionmaker(f.engine).begin() as session:
                observed = await session.get(SourceProbeDriverObservation, reservation.id)
                estimate = await session.get(SourceProbeEstimateRecord, reservation.id)
                assert observed.sql_sha256 == estimate.sql_sha256
                assert observed.expires_at <= reservation.expires_at
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(AuditEvent)
                        .where(
                            AuditEvent.action == SourceProbeAction.DRIVER_OBSERVED,
                            AuditEvent.resource_id == reservation.id,
                        )
                    )
                    == 1
                )

    asyncio.run(run())


@pytest.mark.parametrize("change", ["foreign", "cancel", "mapping"])
def test_invalid_authority_never_connects_or_explains(monkeypatch, change):
    async def run():
        async with driver_fixture(monkeypatch) as (
            f,
            _,
            jobs,
            lease,
            mapping,
            revoker,
            reservation,
            driver,
            transports,
            probe,
        ):
            identity = f.identity()
            if change == "foreign":
                identity = f.identity(1)
            elif change == "cancel":
                await jobs.cancel(identity, lease.job_id)
            else:
                await revoker.revoke(identity, mapping.id)
            with pytest.raises((AccessDenied, StaleJobLease)):
                await driver.run(identity, lease, reservation.id)
            assert not transports and probe.await_count == 0
            assert await observation_count(f, reservation.id) == 0

    asyncio.run(run())


def test_revocation_after_connection_blocks_explain_and_keeps_unknown_marker(monkeypatch):
    async def run():
        async with driver_fixture(monkeypatch) as (
            f,
            _,
            _,
            lease,
            mapping,
            revoker,
            reservation,
            driver,
            _,
            probe,
        ):

            @asynccontextmanager
            async def revoke_during_connect(*args, **kwargs):
                await revoker.revoke(f.identity(), mapping.id)
                yield object()

            monkeypatch.setattr(
                "backend.app.services.source_probe_driver.postgres_source_transport",
                revoke_during_connect,
            )
            with pytest.raises(AccessDenied):
                await driver.run(f.identity(), lease, reservation.id)
            assert probe.await_count == 0
            assert await observation_count(f, reservation.id) == 0
            async with async_sessionmaker(f.engine).begin() as session:
                assert await session.get(SourceProbeIssuedEffect, reservation.id) is not None

    asyncio.run(run())


def test_transport_failure_does_not_manufacture_driver_observation_or_retry(monkeypatch):
    async def run():
        async with driver_fixture(monkeypatch) as (
            f,
            _,
            _,
            lease,
            _,
            _,
            reservation,
            driver,
            _,
            probe,
        ):

            @asynccontextmanager
            async def unavailable(*args, **kwargs):
                raise SourceTransportUnavailable()
                yield

            monkeypatch.setattr(
                "backend.app.services.source_probe_driver.postgres_source_transport", unavailable
            )
            with pytest.raises(SourceProbeAttemptUnknown):
                await driver.run(f.identity(), lease, reservation.id)
            assert await observation_count(f, reservation.id) == 0
            assert probe.await_count == 0
            with pytest.raises(SourceProbeCredentialAlreadyResolved):
                await driver.run(f.identity(), lease, reservation.id)

    asyncio.run(run())


@pytest.mark.parametrize("deferred", [False, True])
def test_driver_audit_failure_keeps_staging_unverified(monkeypatch, deferred):
    async def run():
        async with driver_fixture(monkeypatch) as (
            f,
            _,
            _,
            lease,
            _,
            _,
            reservation,
            driver,
            _,
            probe,
        ):
            if deferred:
                async with deferred_audit_failure(f, SourceProbeAction.DRIVER_OBSERVED):
                    with pytest.raises(DBAPIError, match="synthetic deferred audit rejection"):
                        await driver.run(f.identity(), lease, reservation.id)
            else:
                original = AuditRepository.record

                async def reject(self, action, *args, **kwargs):
                    if action == SourceProbeAction.DRIVER_OBSERVED:
                        raise RuntimeError("synthetic driver audit rejection")
                    return await original(self, action, *args, **kwargs)

                monkeypatch.setattr(AuditRepository, "record", reject)
                with pytest.raises(RuntimeError, match="synthetic driver audit rejection"):
                    await driver.run(f.identity(), lease, reservation.id)
            assert probe.await_count == 1
            assert await observation_count(f, reservation.id) == 0
            async with async_sessionmaker(f.engine).begin() as session:
                assert await session.get(SourceProbeEstimateRecord, reservation.id) is not None

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["UPDATE", "DELETE", "TRUNCATE"])
def test_driver_observations_are_immutable_with_mutation_privileges(monkeypatch, operation):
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
            async with inputs.reads.begin() as session:
                role = await session.scalar(text("SELECT current_user"))
            quoted = f.engine.dialect.identifier_preparer.quote(role)
            async with async_sessionmaker(f.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE,DELETE,TRUNCATE ON source_probe_driver_observations, "
                        "source_cost_authorizations, source_select_issued_effects, "
                        "source_select_credential_resolutions, source_result_records "
                        f"TO {quoted}"
                    )
                )
            statement = {
                "UPDATE": "UPDATE source_probe_driver_observations SET kind=kind WHERE false",
                "DELETE": "DELETE FROM source_probe_driver_observations WHERE false",
                "TRUNCATE": (
                    "TRUNCATE source_probe_driver_observations, source_cost_authorizations, "
                    "source_select_issued_effects, source_select_credential_resolutions, "
                    "source_result_records"
                ),
            }[operation]
            with pytest.raises(DBAPIError, match="source mappings are immutable"):
                async with inputs.reads.begin() as session:
                    await session.execute(text(statement))

    asyncio.run(run())


def test_driver_observation_rls_is_exact_tenant_and_owner(monkeypatch):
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
            for organization, owner, expected in (
                (None, None, 0),
                (f.organizations[0], f.memberships[0], 1),
                (f.organizations[0], f.memberships[1], 0),
                (f.organizations[1], f.memberships[0], 0),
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
                            .select_from(SourceProbeDriverObservation)
                            .where(SourceProbeDriverObservation.id == reservation.id)
                        )
                        == expected
                    )

    asyncio.run(run())


def test_actual_scoped_explain_and_control_plane_driver_persist_without_select(monkeypatch):
    from backend.app.connectors.postgres_query_reader import probe_postgres_scoped_statement

    async def run():
        async with driver_fixture(monkeypatch) as (
            f,
            _,
            _,
            lease,
            mapping,
            _,
            reservation,
            driver,
            _,
            _,
        ):
            plan = await driver._credentials._plans.read(f.identity(), lease)
            scope = await driver._credentials._mappings.resolve(
                f.identity(),
                plan.source_id,
                mapping.id,
                expected_catalog_version_id=plan.column_policy.catalog_version_id,
                expected_credential_version_id=plan.source_fence.credential_version_id,
            )
            with demo_database() as operator:
                operator.execute(
                    sql.SQL("REVOKE CREATE,TEMPORARY ON DATABASE {} FROM PUBLIC").format(
                        sql.Identifier(operator.info.dbname)
                    )
                )
                operator.execute("CREATE SCHEMA ledger")
                operator.execute(
                    "CREATE TABLE ledger.entries(id bigint NOT NULL,"
                    "event_time timestamptz NOT NULL,"
                    "amount numeric(18,2) NOT NULL,currency text NOT NULL,status text NOT NULL,"
                    "region text NOT NULL,tenant_id uuid NOT NULL)"
                )
                operator.execute(
                    sql.SQL(
                        "CREATE ROLE {} LOGIN PASSWORD {} NOSUPERUSER NOCREATEDB NOCREATEROLE "
                        "NOINHERIT NOBYPASSRLS NOREPLICATION"
                    ).format(
                        sql.Identifier(scope.reader_role),
                        sql.Literal("synthetic_password_never_persisted"),
                    )
                )
                try:
                    operator.execute(
                        sql.SQL("GRANT USAGE ON SCHEMA ledger TO {}").format(
                            sql.Identifier(scope.reader_role)
                        )
                    )
                    operator.execute(
                        sql.SQL("GRANT SELECT ON ledger.entries TO {}").format(
                            sql.Identifier(scope.reader_role)
                        )
                    )
                    operator.execute("ALTER TABLE ledger.entries ENABLE ROW LEVEL SECURITY")
                    operator.execute("ALTER TABLE ledger.entries FORCE ROW LEVEL SECURITY")
                    operator.execute(
                        sql.SQL(
                            "CREATE POLICY {} ON ledger.entries FOR SELECT TO {} "
                            "USING(tenant_id={}::uuid)"
                        ).format(
                            sql.Identifier(scope.policy_name),
                            sql.Identifier(scope.reader_role),
                            sql.Literal(str(scope.tenant_value)),
                        )
                    )
                    statements = []
                    original = psycopg.AsyncCursor.execute

                    async def capture(self, query, *args, **kwargs):
                        statements.append(
                            query if isinstance(query, str) else query.as_string(self.connection)
                        )
                        return await original(self, query, *args, **kwargs)

                    monkeypatch.setattr(psycopg.AsyncCursor, "execute", capture)

                    @asynccontextmanager
                    async def actual_transport(*args, **kwargs):
                        await kwargs["before_connect"]()
                        dsn = make_conninfo(
                            demo_dsn(operator.info.dbname),
                            user=kwargs["username"].get_secret_value(),
                            password=kwargs["password"].get_secret_value(),
                        )
                        async with await psycopg.AsyncConnection.connect(
                            dsn, autocommit=True
                        ) as connection:
                            yield connection

                    monkeypatch.setattr(
                        "backend.app.services.source_probe_driver.postgres_source_transport",
                        actual_transport,
                    )
                    monkeypatch.setattr(
                        "backend.app.services.source_probe_driver.probe_postgres_scoped_statement",
                        probe_postgres_scoped_statement,
                    )
                    receipt = await driver.run(f.identity(), lease, reservation.id)
                    assert await observation_count(f, receipt.id) == 1
                    assert plan.queries[0].sql not in statements
                    explains = [s for s in statements if s.startswith("EXPLAIN")]
                    assert len(explains) == 1 and "ANALYZE FALSE" in explains[0]
                finally:
                    operator.execute(
                        sql.SQL("DROP OWNED BY {}").format(sql.Identifier(scope.reader_role))
                    )
                    operator.execute(
                        sql.SQL("DROP ROLE {}").format(sql.Identifier(scope.reader_role))
                    )

    asyncio.run(run())


@pytest.mark.parametrize("change", ["sql", "source", "catalog", "deadline"])
def test_native_driver_guard_rejects_changed_estimate_binding(monkeypatch, change):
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
            async with async_sessionmaker(f.engine).begin() as session:
                observed = await session.get(SourceProbeDriverObservation, reservation.id)
                values = {
                    column.name: getattr(observed, column.name)
                    for column in SourceProbeDriverObservation.__table__.columns
                }
            if change == "sql":
                values["sql_sha256"] = "0" * 64
            elif change == "source":
                values["source_id"] = uuid4()
            elif change == "catalog":
                values["catalog_version_id"] = uuid4()
            else:
                values["expires_at"] += timedelta(seconds=1)
            with pytest.raises(
                DBAPIError, match="driver observation requires exact encrypted estimate"
            ):
                async with inputs.reads.begin() as session:
                    await set_tenant_context(session, f.organizations[0])
                    await session.execute(
                        text("SELECT set_config('querypilot.question_owner_id',:owner,true)"),
                        {"owner": str(f.memberships[0])},
                    )
                    session.add(SourceProbeDriverObservation(**values))
                    await session.flush()

    asyncio.run(run())


def test_whole_attempt_deadline_cancels_preparation_without_source_dispatch(monkeypatch):
    async def run():
        async with driver_fixture(monkeypatch) as (
            f,
            _,
            _,
            lease,
            _,
            _,
            reservation,
            driver,
            transports,
            probe,
        ):
            resolve = driver._credentials.resolve
            current = driver._current

            async def delayed_plan(*args):
                await asyncio.Event().wait()

            async def resolved(*args):
                credential = await resolve(*args)
                monkeypatch.setattr(driver._credentials._plans, "read", delayed_plan)
                return credential

            async def short_window(*args):
                pins, _ = await current(*args)
                return pins, pins[-1] - timedelta(milliseconds=50)

            monkeypatch.setattr(driver._credentials, "resolve", resolved)
            monkeypatch.setattr(driver, "_current", short_window)
            with pytest.raises(SourceProbeAttemptUnknown):
                await driver.run(f.identity(), lease, reservation.id)
            assert not transports and probe.await_count == 0
            assert await observation_count(f, reservation.id) == 0

    asyncio.run(run())
