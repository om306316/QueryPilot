import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.connectors.credentials import CredentialDecryptor, CredentialEncryptor
from backend.app.connectors.postgres_catalog import DiscoveredColumn
from backend.app.connectors.postgres_row_scope import SourceRowScope
from backend.app.models import QueryReservation
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import StaleJobLease
from backend.app.security.authorization import AccessDenied
from backend.app.security.catalog_columns import RelationColumns
from backend.app.security.query_reservations import (
    QueryReservationConflict,
    QueryReservationUnavailable,
)
from backend.app.security.source_policy import SourceScope
from backend.app.security.source_row_mapping import SourceMappingDecryptor, SourceMappingEncryptor
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.column_policy import ColumnPolicyService
from backend.app.services.query_reservations import QueryReservationWriter
from backend.app.services.source_grants import SourceGrantService
from backend.app.services.source_row_mapping import SourceMappingReader, SourceMappingWriter
from backend.tests.tenant_database import DATABASE_URL
from backend.tests.test_metric_plan_records_postgres import staging
from backend.tests.test_semantic_metrics import RELATION, catalog

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires migrated disposable PostgreSQL with CREATEROLE"
)


@asynccontextmanager
async def reservations(monkeypatch):
    original = catalog()
    extended = replace(
        original,
        relations=(
            replace(
                original.relations[0],
                columns=original.relations[0].columns
                + (DiscoveredColumn("tenant_id", "uuid", False),),
            ),
        ),
    )
    monkeypatch.setattr("backend.tests.test_semantic_metrics_postgres.catalog", lambda: extended)
    async with staging() as (f, inputs, jobs, lease, source, _, plans, reader):
        async with inputs.reads.begin() as session:
            role = await session.scalar(text("SELECT current_user"))
        quoted = f.engine.dialect.identifier_preparer.quote(role)
        async with async_sessionmaker(f.engine).begin() as session:
            await session.execute(
                text(
                    f"GRANT INSERT ON source_row_mappings,source_row_mapping_revocations "
                    f"TO {f.quoted_role}"
                )
            )
            await session.execute(
                text(
                    "GRANT SELECT (id,organization_id,source_id,catalog_version_id,schema_name,"
                    f"table_name) ON source_row_mappings TO {f.quoted_role}"
                )
            )
            await session.execute(
                text(f"GRANT SELECT ON source_row_mapping_revocations TO {f.quoted_role}")
            )
            await session.execute(text(f"GRANT SELECT,INSERT ON query_reservations TO {quoted}"))
            await session.execute(
                text(
                    "GRANT SELECT ON source_row_mappings,source_row_mapping_revocations "
                    f"TO {quoted}"
                )
            )
        payload = await reader._planner.plan(f.identity(), lease)
        catalog_id = payload.column_policy.catalog_version_id
        for scope in (SourceScope.CATALOG_READ, SourceScope.QUERY_EXECUTE):
            await ColumnPolicyService(inputs.writes).grant(
                f.identity(),
                source,
                f.memberships[0],
                scope,
                (RelationColumns(RELATION, tuple(c.name for c in extended.relations[0].columns)),),
                expected_revision=1,
                expected_eligibility_revision=1,
                expected_catalog_version_id=catalog_id,
            )
        mapping_writer = SourceMappingWriter(
            inputs.writes, SourceMappingEncryptor(CredentialEncryptor(inputs.unwrapper.keys))
        )
        mapping_reader = SourceMappingReader(
            inputs.reads, SourceMappingDecryptor(CredentialDecryptor(inputs.unwrapper))
        )
        mapping = await mapping_writer.attest(
            f.identity(),
            source,
            SourceRowScope(RELATION, "synthetic_reader", "tenant", "tenant_id", uuid4()),
            expected_catalog_version_id=catalog_id,
            expected_credential_version_id=payload.source_fence.credential_version_id,
        )
        plan = await plans.create(f.identity(), lease)
        writer = QueryReservationWriter(inputs.reads, reader, mapping_reader)
        yield f, inputs, jobs, lease, source, mapping, mapping_writer, plan, writer


def test_owned_staged_statement_reservation_is_atomic_unique_and_clipped(monkeypatch):
    async def run():
        async with reservations(monkeypatch) as (f, inputs, _, lease, _, mapping, _, plan, writer):
            receipt = await writer.reserve(f.identity(), lease, mapping.id, 0)
            assert receipt.plan_id == plan.id and receipt.mapping_id == mapping.id
            assert receipt.status == "requires_estimate_and_issuance"
            assert 0 < (receipt.expires_at - receipt.created_at).total_seconds() <= 10
            assert receipt.expires_at <= plan.expires_at
            with pytest.raises(QueryReservationConflict):
                await writer.reserve(f.identity(), lease, mapping.id, 0)
            second = await writer.reserve(f.identity(), lease, mapping.id, 1)
            assert second.id != receipt.id
            with pytest.raises(QueryReservationUnavailable):
                await writer.reserve(f.identity(), lease, mapping.id, 2)
            async with inputs.reads.begin() as session:
                await load_question_owner(session, f.identity())
                assert await session.scalar(select(func.count()).select_from(QueryReservation)) == 2

    asyncio.run(run())


@pytest.mark.parametrize("change", ["foreign", "cancel", "mapping", "query", "lease"])
def test_revoked_unowned_or_stale_authority_cannot_reserve_a_statement(monkeypatch, change):
    async def run():
        async with reservations(monkeypatch) as (
            f,
            inputs,
            jobs,
            lease,
            source,
            mapping,
            revoker,
            _,
            writer,
        ):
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
                await SourceGrantService(inputs.writes).change(
                    identity,
                    source,
                    f.memberships[0],
                    SourceScope.QUERY_EXECUTE,
                    enabled=False,
                    expected_revision=1,
                    expected_membership_revision=1,
                    expected_source_revision=1,
                )
            with pytest.raises((AccessDenied, StaleJobLease)):
                await writer.reserve(identity, lease, mapping.id, 0)
            async with async_sessionmaker(f.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(QueryReservation)
                        .where(QueryReservation.job_id == lease.job_id)
                    )
                    == 0
                )

    asyncio.run(run())


@pytest.mark.parametrize("operation", ["UPDATE", "DELETE", "TRUNCATE"])
def test_native_reservations_are_immutable_with_explicit_mutation_privileges(
    monkeypatch, operation
):
    async def run():
        async with reservations(monkeypatch) as (f, inputs, _, lease, _, mapping, _, _, writer):
            await writer.reserve(f.identity(), lease, mapping.id, 0)
            async with inputs.reads.begin() as session:
                role = await session.scalar(text("SELECT current_user"))
            quoted = f.engine.dialect.identifier_preparer.quote(role)
            async with async_sessionmaker(f.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE,DELETE,TRUNCATE ON query_reservations, "
                        f"source_probe_issued_effects, source_probe_credential_resolutions, "
                        f"source_probe_estimate_records, source_probe_driver_observations, "
                        f"source_cost_authorizations, source_select_issued_effects, "
                        f"source_select_credential_resolutions, source_result_records "
                        f"TO {quoted}"
                    )
                )
            statement = {
                "UPDATE": "UPDATE query_reservations SET statement_index=statement_index "
                "WHERE false",
                "DELETE": "DELETE FROM query_reservations WHERE false",
                "TRUNCATE": "TRUNCATE query_reservations, source_probe_issued_effects, "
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


def test_mapping_revocation_after_resolution_still_prevents_reservation(monkeypatch):
    async def run():
        async with reservations(monkeypatch) as (f, _, _, lease, _, mapping, revoker, _, writer):
            original = writer._mappings.resolve

            async def revoked(*args, **kwargs):
                scope = await original(*args, **kwargs)
                await revoker.revoke(f.identity(), mapping.id)
                return scope

            monkeypatch.setattr(writer._mappings, "resolve", revoked)
            with pytest.raises(QueryReservationUnavailable):
                await writer.reserve(f.identity(), lease, mapping.id, 0)

    asyncio.run(run())


def test_selected_sql_must_re_admit_against_the_exact_mapping_relation(monkeypatch):
    async def run():
        async with reservations(monkeypatch) as (f, _, _, lease, _, mapping, _, _, writer):
            original = writer._mappings.resolve

            async def wrong_relation(*args, **kwargs):
                scope = await original(*args, **kwargs)
                return replace(scope, relation=replace(scope.relation, table="different"))

            monkeypatch.setattr(writer._mappings, "resolve", wrong_relation)
            with pytest.raises(QueryReservationUnavailable):
                await writer.reserve(f.identity(), lease, mapping.id, 0)

    asyncio.run(run())


def test_native_insert_rechecks_mapping_revocation_not_just_the_service_receipt(monkeypatch):
    async def run():
        async with reservations(monkeypatch) as (
            f,
            inputs,
            _,
            lease,
            _,
            mapping,
            revoker,
            _,
            writer,
        ):
            receipt = await writer.reserve(f.identity(), lease, mapping.id, 0)
            async with async_sessionmaker(f.engine).begin() as session:
                row = await session.get(QueryReservation, receipt.id)
                values = {
                    column.name: getattr(row, column.name)
                    for column in QueryReservation.__table__.columns
                }
            values["id"], values["statement_index"] = uuid4(), 1
            await revoker.revoke(f.identity(), mapping.id)
            with pytest.raises(DBAPIError, match="current plan and mapping"):
                async with inputs.reads.begin() as session:
                    await load_question_owner(session, f.identity())
                    await session.execute(QueryReservation.__table__.insert().values(**values))

    asyncio.run(run())


def test_reservation_rls_requires_exact_owner_and_organization(monkeypatch):
    async def run():
        async with reservations(monkeypatch) as (f, inputs, _, lease, _, mapping, _, _, writer):
            await writer.reserve(f.identity(), lease, mapping.id, 0)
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
                        await session.scalar(select(func.count()).select_from(QueryReservation))
                        == expected
                    )

    asyncio.run(run())


def test_reservation_audit_failure_rolls_back_the_irreversible_statement_slot(monkeypatch):
    async def run():
        async with reservations(monkeypatch) as (f, inputs, _, lease, _, mapping, _, _, writer):
            original = AuditRepository.record

            async def record(repository, action, *args):
                if action == "source.query.reserved":
                    raise RuntimeError("reservation audit")
                return await original(repository, action, *args)

            with monkeypatch.context() as patch:
                patch.setattr(AuditRepository, "record", record)
                with pytest.raises(RuntimeError, match="reservation audit"):
                    await writer.reserve(f.identity(), lease, mapping.id, 0)
            receipt = await writer.reserve(f.identity(), lease, mapping.id, 0)
            async with inputs.reads.begin() as session:
                await load_question_owner(session, f.identity())
                assert await session.scalar(select(QueryReservation.id)) == receipt.id

    asyncio.run(run())
