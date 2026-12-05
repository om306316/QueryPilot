import asyncio
import secrets
from contextlib import asynccontextmanager
from dataclasses import replace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from pydantic import SecretBytes
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.connectors.credentials import (
    CredentialDecryptor,
    CredentialEncryptor,
    DevelopmentKeyManager,
)
from backend.app.connectors.postgres_catalog import RelationName
from backend.app.connectors.postgres_row_scope import SourceRowScope
from backend.app.models import SourceColumnPolicy, SourceRowMapping, SourceRowMappingRevocation
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import AccessDenied
from backend.app.security.catalog_columns import RelationColumns
from backend.app.security.source_policy import SourceConflict, SourceScope
from backend.app.security.source_row_mapping import (
    SourceMappingDecryptor,
    SourceMappingEncryptor,
)
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.source_grants import SourceGrantService
from backend.app.services.source_row_mapping import SourceMappingReader, SourceMappingWriter
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_column_policy_postgres import policy_store
from backend.tests.test_schema_catalog_postgres import document, grant_catalog
from backend.tests.test_source_store_postgres import registration, store

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)
RELATION = RelationName("commerce", "orders")
SELECTION = (RelationColumns(RELATION, ("id",)),)


@asynccontextmanager
async def mappings(type_name="uuid"):
    async with (
        database() as fixture,
        store(fixture) as services,
        policy_store(fixture, services) as (catalogs, policies),
    ):
        identity = fixture.identity()
        source = await services.service.register(identity, registration())
        fence = await grant_catalog(fixture, services, source.id)
        catalog = await catalogs.publish(
            identity, source.id, document(type_name), expected_fence=fence, expected_revision=0
        )
        grants = SourceGrantService(services.sessions)
        await grants.change(
            identity,
            source.id,
            fixture.memberships[0],
            SourceScope.QUERY_EXECUTE,
            enabled=True,
            expected_revision=0,
            expected_membership_revision=1,
            expected_source_revision=1,
        )
        for scope in (SourceScope.CATALOG_READ, SourceScope.QUERY_EXECUTE):
            await policies.grant(
                identity,
                source.id,
                fixture.memberships[0],
                scope,
                SELECTION,
                expected_revision=0,
                expected_eligibility_revision=1,
                expected_catalog_version_id=catalog.id,
            )
        role = f"qp_mapping_reader_{uuid4().hex}"
        quoted = fixture.engine.dialect.identifier_preparer.quote(role)
        async with async_sessionmaker(fixture.engine).begin() as session:
            await session.execute(
                text(
                    f"GRANT INSERT ON source_row_mappings, source_row_mapping_revocations "
                    f"TO {fixture.quoted_role}"
                )
            )
            await session.execute(
                text(
                    "GRANT SELECT (id,organization_id,source_id,catalog_version_id,schema_name,"
                    "table_name) ON source_row_mappings "
                    f"TO {fixture.quoted_role}"
                )
            )
            await session.execute(
                text(f"GRANT SELECT ON source_row_mapping_revocations TO {fixture.quoted_role}")
            )
            await session.execute(text(f"CREATE ROLE {quoted} NOLOGIN NOSUPERUSER NOBYPASSRLS"))
            await session.execute(text(f"GRANT USAGE ON SCHEMA public TO {quoted}"))
            await session.execute(
                text(
                    "GRANT SELECT ON users, memberships, organizations, data_sources, "
                    "source_grants, "
                    "source_column_policies, schema_versions, source_catalog_heads, "
                    f"source_row_mappings, source_row_mapping_revocations TO {quoted}"
                )
            )
            await session.execute(text(f"GRANT UPDATE (name) ON organizations TO {quoted}"))
            await session.execute(text(f"GRANT INSERT ON audit_events TO {quoted}"))
        engine = create_async_engine(
            DATABASE_URL, hide_parameters=True, connect_args={"server_settings": {"role": role}}
        )
        read_sessions = async_sessionmaker(engine)
        keys = DevelopmentKeyManager(
            {"test": SecretBytes(secrets.token_bytes(32))}, "test", environment="test"
        )
        unwrap = AsyncMock(wraps=keys.unwrap)
        keys.unwrap = unwrap
        writer = SourceMappingWriter(
            services.sessions, SourceMappingEncryptor(CredentialEncryptor(keys))
        )
        reader = SourceMappingReader(
            read_sessions, SourceMappingDecryptor(CredentialDecryptor(keys))
        )
        selection = SourceRowScope(RELATION, "synthetic_reader", "fixed_tenant", "id", uuid4())
        pins = dict(
            expected_catalog_version_id=catalog.id,
            expected_credential_version_id=source.credential_version_id,
        )
        try:
            yield (
                fixture,
                services,
                catalogs,
                policies,
                source,
                selection,
                writer,
                reader,
                unwrap,
                pins,
                read_sessions,
            )
        finally:
            await engine.dispose()
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(text(f"DROP OWNED BY {quoted}"))
                await session.execute(text(f"DROP ROLE {quoted}"))


def test_native_mapping_is_encrypted_wrap_blind_audited_and_query_scoped():
    async def run():
        async with mappings() as (f, services, _, _, source, scope, writer, reader, _, pins, _):
            receipt = await writer.attest(f.identity(), source.id, scope, **pins)
            assert receipt.status == "operator_attested_requires_native_policy_verification"
            assert await reader.resolve(f.identity(), source.id, receipt.id, **pins) == scope
            with pytest.raises(DBAPIError):
                async with services.sessions.begin() as session:
                    await session.execute(select(SourceRowMapping.ciphertext))
            async with async_sessionmaker(f.engine).begin() as session:
                row = await session.get(SourceRowMapping, receipt.id)
                assert str(scope.tenant_value).encode() not in row.ciphertext
            with pytest.raises(SourceConflict):
                await writer.attest(f.identity(), source.id, scope, **pins)
            await writer.revoke(f.identity(), receipt.id)
            with pytest.raises(SourceConflict):
                await writer.revoke(f.identity(), receipt.id)

    asyncio.run(run())


def test_query_mapping_resolution_does_not_borrow_catalog_read_authority():
    async def run():
        async with mappings() as (f, services, _, _, source, scope, writer, reader, _, pins, _):
            receipt = await writer.attest(f.identity(), source.id, scope, **pins)
            await SourceGrantService(services.sessions).change(
                f.identity(),
                source.id,
                f.memberships[0],
                SourceScope.CATALOG_READ,
                enabled=False,
                expected_revision=1,
                expected_membership_revision=1,
                expected_source_revision=1,
            )
            assert await reader.resolve(f.identity(), source.id, receipt.id, **pins) == scope

    asyncio.run(run())


@pytest.mark.parametrize("change", ["admin", "actor_revision", "catalog"])
def test_native_mapping_insert_requires_current_admin_and_source_pins(change):
    async def run():
        async with mappings() as (f, services, _, _, source, scope, writer, _, _, pins, _):
            receipt = await writer.attest(f.identity(), source.id, scope, **pins)
            async with async_sessionmaker(f.engine).begin() as session:
                row = await session.get(SourceRowMapping, receipt.id)
                values = {
                    column.name: getattr(row, column.name)
                    for column in SourceRowMapping.__table__.columns
                }
                values["id"], values["table_name"] = uuid4(), "another"
                if change == "admin":
                    await session.execute(
                        text(
                            "UPDATE memberships SET role='ANALYST',revision=revision+1 WHERE id=:id"
                        ),
                        {"id": f.memberships[0]},
                    )
                elif change == "actor_revision":
                    values["user_revision"] += 1
                else:
                    values["catalog_version_id"] = uuid4()
            expected = "current source catalog" if change == "catalog" else "current administrator"
            with pytest.raises(DBAPIError, match=expected):
                async with services.sessions.begin() as session:
                    await set_tenant_context(session, f.organizations[0])
                    await session.execute(SourceRowMapping.__table__.insert().values(**values))

    asyncio.run(run())


@pytest.mark.parametrize(
    "change", ["foreign", "mapping", "query", "catalog", "credential", "columns"]
)
def test_mapping_current_gates_deny_before_key_unwrap(change):
    async def run():
        async with mappings() as (
            f,
            services,
            catalogs,
            policies,
            source,
            scope,
            writer,
            reader,
            unwrap,
            pins,
            _,
        ):
            receipt = await writer.attest(f.identity(), source.id, scope, **pins)
            identity = f.identity()
            if change == "foreign":
                identity = f.identity(1)
            elif change == "mapping":
                await writer.revoke(identity, receipt.id)
            elif change == "query":
                await SourceGrantService(services.sessions).change(
                    identity,
                    source.id,
                    f.memberships[0],
                    SourceScope.QUERY_EXECUTE,
                    enabled=False,
                    expected_revision=1,
                    expected_membership_revision=1,
                    expected_source_revision=1,
                )
            elif change == "catalog":
                fence = await SourceGrantService(services.sessions).authorize(
                    identity, source.id, SourceScope.CATALOG_READ
                )
                await catalogs.publish(
                    identity, source.id, document(), expected_fence=fence, expected_revision=1
                )
            elif change == "credential":
                await services.service.rotate(
                    identity, source.id, registration().credentials, expected_revision=1
                )
            else:
                async with async_sessionmaker(f.engine).begin() as session:
                    policy_id = await session.scalar(
                        select(SourceColumnPolicy.id).where(
                            SourceColumnPolicy.organization_id == f.organizations[0],
                            SourceColumnPolicy.source_id == source.id,
                            SourceColumnPolicy.scope == SourceScope.QUERY_EXECUTE.value,
                        )
                    )
                await policies.revoke(
                    identity,
                    source.id,
                    policy_id,
                    expected_revision=1,
                    expected_scope=SourceScope.QUERY_EXECUTE,
                )
            with pytest.raises(AccessDenied):
                await reader.resolve(identity, source.id, receipt.id, **pins)
            assert unwrap.await_count == 0

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["UPDATE", "DELETE", "TRUNCATE"])
def test_native_mapping_and_revocation_are_immutable_even_with_write_privileges(operation):
    async def run():
        async with mappings() as (f, services, _, _, source, scope, writer, _, _, pins, _):
            receipt = await writer.attest(f.identity(), source.id, scope, **pins)
            await writer.revoke(f.identity(), receipt.id)
            for table in ("source_row_mappings", "source_row_mapping_revocations"):
                async with async_sessionmaker(f.engine).begin() as session:
                    await session.execute(
                        text(
                            f"GRANT UPDATE,DELETE,TRUNCATE ON source_row_mappings, "
                            "source_row_mapping_revocations, query_reservations, "
                            f"source_probe_issued_effects, source_probe_credential_resolutions, "
                            f"source_probe_estimate_records, source_probe_driver_observations, "
                            f"source_cost_authorizations, source_select_issued_effects, "
                            f"source_select_credential_resolutions, source_result_records "
                            f"TO {f.quoted_role}"
                        )
                    )
                    await session.execute(
                        text(
                            "GRANT SELECT (user_revision) ON source_row_mappings "
                            f"TO {f.quoted_role}"
                        )
                    )
                statement = {
                    "UPDATE": f"UPDATE {table} SET user_revision=user_revision WHERE false",
                    "DELETE": f"DELETE FROM {table} WHERE false",
                    "TRUNCATE": "TRUNCATE source_row_mappings, source_row_mapping_revocations, "
                    "query_reservations, source_probe_issued_effects, "
                    "source_probe_credential_resolutions, source_probe_estimate_records, "
                    "source_probe_driver_observations, source_cost_authorizations, "
                    "source_select_issued_effects, source_select_credential_resolutions, "
                    "source_result_records",
                }[operation]
                with pytest.raises(DBAPIError, match="source mappings are immutable"):
                    async with services.sessions.begin() as session:
                        await set_tenant_context(session, f.organizations[0])
                        await session.execute(text(statement))

    asyncio.run(run())


def test_mapping_rls_filters_missing_or_foreign_tenant_context():
    async def run():
        async with mappings() as (f, _, _, _, source, scope, writer, _, _, pins, reads):
            await writer.attest(f.identity(), source.id, scope, **pins)
            for organization, count in (
                (None, 0),
                (f.organizations[1], 0),
                (f.organizations[0], 1),
            ):
                async with reads.begin() as session:
                    if organization is not None:
                        await set_tenant_context(session, organization)
                    assert (
                        await session.scalar(select(func.count()).select_from(SourceRowMapping))
                        == count
                    )

    asyncio.run(run())


def test_wrong_tenant_column_type_and_unknown_column_cannot_be_attested():
    async def run():
        async with mappings("bigint") as (f, _, _, _, source, scope, writer, _, _, pins, _):
            for selection in (scope, replace(scope, tenant_column="missing")):
                with pytest.raises(AccessDenied):
                    await writer.attest(f.identity(), source.id, selection, **pins)

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["attest", "revoke", "read"])
def test_mapping_audit_failure_does_not_release_or_commit_mapping_changes(operation, monkeypatch):
    async def run():
        async with mappings() as (f, _, _, _, source, scope, writer, reader, _, pins, _):
            receipt = None
            if operation != "attest":
                receipt = await writer.attest(f.identity(), source.id, scope, **pins)
            with monkeypatch.context() as patch:
                patch.setattr(
                    AuditRepository, "record", AsyncMock(side_effect=RuntimeError("audit"))
                )
                with pytest.raises(RuntimeError, match="audit"):
                    if operation == "attest":
                        await writer.attest(f.identity(), source.id, scope, **pins)
                    elif operation == "revoke":
                        await writer.revoke(f.identity(), receipt.id)
                    else:
                        await reader.resolve(f.identity(), source.id, receipt.id, **pins)
            async with async_sessionmaker(f.engine).begin() as session:
                assert await session.scalar(
                    select(func.count())
                    .select_from(SourceRowMapping)
                    .where(SourceRowMapping.organization_id == f.organizations[0])
                ) == (0 if operation == "attest" else 1)
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(SourceRowMappingRevocation)
                        .where(SourceRowMappingRevocation.organization_id == f.organizations[0])
                    )
                    == 0
                )

    asyncio.run(run())
