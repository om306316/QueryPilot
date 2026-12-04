import asyncio
from contextlib import asynccontextmanager
from dataclasses import replace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.connectors.catalog_document import encode_catalog_document
from backend.app.models import AuditEvent, Membership, SourceColumnPolicy, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.api_keys import APIKeyService
from backend.app.security.authorization import AccessDenied, Permission, Role, VerifiedIdentity
from backend.app.security.catalog_columns import CatalogPolicyRejected
from backend.app.security.memberships import MembershipService
from backend.app.security.source_policy import SourceAction, SourceConflict, SourceScope
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.column_policy import ColumnPolicyService, ColumnPolicyState
from backend.app.services.source_grants import SourceGrantService
from backend.tests.tenant_database import DATABASE_URL, Fixture, database
from backend.tests.test_catalog_columns import ALL, PARENT, RelationColumns
from backend.tests.test_catalog_document import catalog
from backend.tests.test_schema_catalog_postgres import catalog_store, grant_catalog
from backend.tests.test_source_store_postgres import Store, registration, store

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)
ONE = (RelationColumns(PARENT, ("a",)),)


@asynccontextmanager
async def policy_store(fixture: Fixture, services: Store):
    async with catalog_store(fixture, services) as catalogs:
        async with async_sessionmaker(fixture.engine).begin() as session:
            await session.execute(text(f"GRANT SELECT ON schema_versions TO {fixture.quoted_role}"))
            await session.execute(
                text(f"GRANT SELECT, INSERT ON source_column_policies TO {fixture.quoted_role}")
            )
            await session.execute(
                text(
                    "GRANT UPDATE (enabled, revision, eligibility_revision, catalog_version_id, "
                    f"policy_payload) ON source_column_policies TO {fixture.quoted_role}"
                )
            )
        yield catalogs, ColumnPolicyService(services.sessions)


async def prepare(fixture: Fixture, services: Store, catalogs, index: int = 0):
    source = await services.service.register(fixture.identity(index), registration())
    fence = await grant_catalog(fixture, services, source.id, index)
    published = await catalogs.publish(
        fixture.identity(index),
        source.id,
        encode_catalog_document(catalog()),
        expected_fence=fence,
        expected_revision=0,
    )
    return source, fence, published


def arguments(fixture: Fixture, source, published, **changes):
    return (
        dict(
            identity=fixture.identity(),
            source_id=source.id,
            membership_id=fixture.memberships[0],
            scope=SourceScope.CATALOG_READ,
            selection=ONE,
            expected_revision=0,
            expected_eligibility_revision=1,
            expected_catalog_version_id=published.id,
        )
        | changes
    )


async def audit_count(fixture: Fixture, action: SourceAction) -> int:
    async with async_sessionmaker(fixture.engine).begin() as session:
        return await session.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(
                AuditEvent.organization_id == fixture.organizations[0], AuditEvent.action == action
            )
        )


def test_source_and_admin_eligibility_never_implicitly_disclose_columns_or_merge_scopes() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            policy_store(fixture, services) as (catalogs, policies),
        ):
            source, _, published = await prepare(fixture, services, catalogs)
            with pytest.raises(AccessDenied):
                await policies.read_metadata(fixture.identity(), source.id)
            await SourceGrantService(services.sessions).change(
                fixture.identity(),
                source.id,
                fixture.memberships[0],
                SourceScope.QUERY_EXECUTE,
                enabled=True,
                expected_revision=0,
                expected_membership_revision=1,
                expected_source_revision=1,
            )
            await policies.grant(
                **arguments(
                    fixture, source, published, scope=SourceScope.QUERY_EXECUTE, selection=ALL
                )
            )
            with pytest.raises(AccessDenied):
                await policies.read_metadata(fixture.identity(), source.id)
            state = await policies.grant(**arguments(fixture, source, published))
            assert state.revision == 1 and state.enabled
            metadata = await policies.read_metadata(fixture.identity(), source.id)
            assert [relation.name for relation in metadata.relations] == [PARENT]
            assert [column.name for column in metadata.relations[0].columns] == ["a"]
            assert metadata.relations[0].primary_key == () and metadata.references == ()
            with pytest.raises(SourceConflict):
                await policies.grant(**arguments(fixture, source, published))
            assert await audit_count(fixture, SourceAction.COLUMNS_CHANGED) == 2
            assert await audit_count(fixture, SourceAction.CATALOG_READ) == 1
            async with async_sessionmaker(fixture.engine).begin() as session:
                event = await session.scalar(
                    select(AuditEvent).where(
                        AuditEvent.organization_id == fixture.organizations[0],
                        AuditEvent.action == SourceAction.CATALOG_READ,
                    )
                )
                assert event is not None and event.resource_id == published.id

    asyncio.run(run())


def test_policy_mutations_and_metadata_reads_fail_closed_when_audit_fails(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            policy_store(fixture, services) as (catalogs, policies),
        ):
            source, _, published = await prepare(fixture, services, catalogs)
            args = arguments(fixture, source, published)
            with monkeypatch.context() as patch:
                patch.setattr(
                    AuditRepository, "record", AsyncMock(side_effect=RuntimeError("audit"))
                )
                with pytest.raises(RuntimeError, match="audit"):
                    await policies.grant(**args)
            async with async_sessionmaker(fixture.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(SourceColumnPolicy).where(SourceColumnPolicy.source_id == source.id)
                    )
                    is None
                )
            state = await policies.grant(**args)
            with monkeypatch.context() as patch:
                patch.setattr(
                    AuditRepository, "record", AsyncMock(side_effect=RuntimeError("audit"))
                )
                with pytest.raises(RuntimeError, match="audit"):
                    await policies.grant(**(args | dict(expected_revision=1, selection=ALL)))
                with pytest.raises(RuntimeError, match="audit"):
                    await policies.revoke(
                        fixture.identity(), source.id, state.id, expected_revision=1
                    )
                with pytest.raises(RuntimeError, match="audit"):
                    await policies.read_metadata(fixture.identity(), source.id)
            metadata = await policies.read_metadata(fixture.identity(), source.id)
            assert [column.name for column in metadata.relations[0].columns] == ["a"]
            revoked = await policies.revoke(
                fixture.identity(), source.id, state.id, expected_revision=1
            )
            assert revoked.revision == 2 and not revoked.enabled
            with pytest.raises(AccessDenied):
                await policies.read_metadata(fixture.identity(), source.id)
            rebound = await policies.grant(**(args | dict(expected_revision=2)))
            assert rebound.revision == 3 and rebound.enabled
            assert await audit_count(fixture, SourceAction.COLUMNS_CHANGED) == 3
            assert await audit_count(fixture, SourceAction.CATALOG_READ) == 1

    asyncio.run(run())


@pytest.mark.parametrize("change", ["catalog", "eligibility", "membership", "credential"])
def test_catalog_or_eligibility_reapproval_never_revives_old_column_policy(change: str) -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            policy_store(fixture, services) as (catalogs, policies),
        ):
            identity = fixture.identity()
            source, fence, published = await prepare(fixture, services, catalogs)
            args = arguments(fixture, source, published)
            await policies.grant(**args)
            grants = SourceGrantService(services.sessions)
            member_revision = source_revision = grant_revision = 1
            if change == "membership":
                await MembershipService(services.sessions).change(
                    identity,
                    fixture.memberships[0],
                    role=Role.ADMIN,
                    enabled=True,
                    expected_revision=1,
                )
                member_revision = 2
            elif change == "credential":
                await services.service.rotate(
                    identity, source.id, registration().credentials, expected_revision=1
                )
                source_revision = 2
            elif change == "eligibility":
                await grants.change(
                    identity,
                    source.id,
                    fixture.memberships[0],
                    SourceScope.CATALOG_READ,
                    enabled=False,
                    expected_revision=1,
                    expected_membership_revision=1,
                    expected_source_revision=1,
                )
                grant_revision = 2
            if change != "catalog":
                with pytest.raises(AccessDenied):
                    await policies.read_metadata(identity, source.id)
                await grants.change(
                    identity,
                    source.id,
                    fixture.memberships[0],
                    SourceScope.CATALOG_READ,
                    enabled=True,
                    expected_revision=grant_revision,
                    expected_membership_revision=member_revision,
                    expected_source_revision=source_revision,
                )
                fence = await grants.authorize(identity, source.id, SourceScope.CATALOG_READ)
            if change in {"catalog", "credential"}:
                if change == "credential":
                    with pytest.raises(AccessDenied):
                        await policies.grant(**(args | dict(expected_revision=1)))
                published = await catalogs.publish(
                    identity,
                    source.id,
                    encode_catalog_document(catalog()),
                    expected_fence=fence,
                    expected_revision=1,
                )
            with pytest.raises(AccessDenied):
                await policies.read_metadata(identity, source.id)
            current = arguments(
                fixture,
                source,
                published,
                expected_revision=1,
                expected_eligibility_revision=fence.grant.revision,
            )
            if change in {"catalog", "credential"}:
                with pytest.raises(SourceConflict):
                    await policies.grant(
                        **(
                            current
                            | dict(expected_catalog_version_id=args["expected_catalog_version_id"])
                        )
                    )
            else:
                with pytest.raises(AccessDenied):
                    await policies.grant(**(current | dict(expected_eligibility_revision=1)))
            rebound = await policies.grant(**current)
            assert rebound.revision == 2 and rebound.catalog_version_id == published.id
            assert (await policies.read_metadata(identity, source.id)).relations[0].name == PARENT

    asyncio.run(run())


def test_concurrent_policy_creation_has_one_winner_and_one_audit() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            policy_store(fixture, services) as (catalogs, policies),
        ):
            source, _, published = await prepare(fixture, services, catalogs)
            args = arguments(fixture, source, published)
            outcomes = await asyncio.gather(
                policies.grant(**args), policies.grant(**args), return_exceptions=True
            )
            assert sum(isinstance(outcome, ColumnPolicyState) for outcome in outcomes) == 1
            assert sum(isinstance(outcome, SourceConflict) for outcome in outcomes) == 1
            assert await audit_count(fixture, SourceAction.COLUMNS_CHANGED) == 1
            async with async_sessionmaker(fixture.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(SourceColumnPolicy)
                        .where(SourceColumnPolicy.source_id == source.id)
                    )
                    == 1
                )

    asyncio.run(run())


def test_members_receive_only_explicit_metadata_and_cannot_administer_it_or_use_keys() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            policy_store(fixture, services) as (catalogs, policies),
        ):
            source, _, published = await prepare(fixture, services, catalogs)
            member_id = uuid4()
            async with async_sessionmaker(fixture.engine).begin() as session:
                session.add(
                    Membership(
                        id=member_id,
                        organization_id=fixture.organizations[0],
                        user_id=fixture.users[1],
                        role="ANALYST",
                    )
                )
            await SourceGrantService(services.sessions).change(
                fixture.identity(),
                source.id,
                member_id,
                SourceScope.CATALOG_READ,
                enabled=True,
                expected_revision=0,
                expected_membership_revision=1,
                expected_source_revision=1,
            )
            member = VerifiedIdentity(fixture.users[1], fixture.organizations[0])
            with pytest.raises(AccessDenied):
                await policies.read_metadata(member, source.id)
            args = arguments(fixture, source, published, membership_id=member_id)
            state = await policies.grant(**args)
            assert [
                column.name
                for column in (await policies.read_metadata(member, source.id)).relations[0].columns
            ] == ["a"]
            with pytest.raises(AccessDenied):
                await policies.grant(**(args | dict(identity=member, expected_revision=1)))
            with pytest.raises(AccessDenied):
                await policies.revoke(member, source.id, state.id, expected_revision=1)
            key = await APIKeyService(services.sessions).create(
                fixture.identity(),
                "Synthetic metadata ceiling",
                frozenset({Permission.READ_ORGANIZATION}),
            )
            limited = await APIKeyService(services.sessions).authenticate(key.secret)
            with pytest.raises(AccessDenied):
                await policies.read_metadata(limited, source.id)
            with pytest.raises(AccessDenied):
                await policies.grant(**(args | dict(identity=limited, expected_revision=1)))

    asyncio.run(run())


def test_live_user_and_source_revocation_apply_to_previously_authorized_metadata() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            policy_store(fixture, services) as (catalogs, policies),
        ):
            source, _, published = await prepare(fixture, services, catalogs)
            identity = fixture.identity()
            await policies.grant(**arguments(fixture, source, published))
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    update(User).where(User.id == identity.user_id).values(auth_revision=2)
                )
            with pytest.raises(AccessDenied):
                await policies.read_metadata(identity, source.id)
            fresh = replace(identity, auth_revision=2)
            await policies.read_metadata(fresh, source.id)
            await services.service.revoke(fresh, source.id, expected_revision=1)
            with pytest.raises(AccessDenied):
                await policies.read_metadata(fresh, source.id)

    asyncio.run(run())


def test_column_policy_rls_and_composite_fks_reject_cross_tenant_source_member_and_scope() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            policy_store(fixture, services) as (catalogs, policies),
        ):
            source, _, published = await prepare(fixture, services, catalogs)
            other, _, other_version = await prepare(fixture, services, catalogs)
            foreign, _, foreign_version = await prepare(fixture, services, catalogs, 1)
            first = await policies.grant(**arguments(fixture, source, published))
            second = await policies.grant(
                **arguments(
                    fixture,
                    foreign,
                    foreign_version,
                    identity=fixture.identity(1),
                    membership_id=fixture.memberships[1],
                )
            )
            await SourceGrantService(services.sessions).change(
                fixture.identity(1),
                foreign.id,
                fixture.memberships[1],
                SourceScope.QUERY_EXECUTE,
                enabled=True,
                expected_revision=0,
                expected_membership_revision=1,
                expected_source_revision=1,
            )
            async with services.sessions.begin() as session:
                assert list(await session.scalars(select(SourceColumnPolicy.id))) == []
                await set_tenant_context(session, fixture.organizations[1])
                assert list(await session.scalars(select(SourceColumnPolicy.id))) == [second.id]
            with pytest.raises(AccessDenied):
                await policies.read_metadata(fixture.identity(1), source.id)
            with pytest.raises(AccessDenied):
                await policies.grant(
                    **arguments(fixture, other, other_version, membership_id=fixture.memberships[1])
                )
            base = dict(
                organization_id=fixture.organizations[0],
                source_id=other.id,
                membership_id=fixture.memberships[0],
                scope=SourceScope.CATALOG_READ.value,
                enabled=True,
                revision=1,
                eligibility_revision=1,
                catalog_version_id=other_version.id,
                policy_payload=b"{}",
            )
            for fields in (
                dict(catalog_version_id=published.id),
                dict(catalog_version_id=foreign_version.id),
                dict(membership_id=fixture.memberships[1]),
                dict(scope=SourceScope.QUERY_EXECUTE.value),
                dict(policy_payload=b""),
                dict(policy_payload=b"x" * 262145),
                dict(
                    organization_id=fixture.organizations[1],
                    source_id=foreign.id,
                    membership_id=fixture.memberships[1],
                    catalog_version_id=foreign_version.id,
                    scope=SourceScope.QUERY_EXECUTE.value,
                ),
            ):
                with pytest.raises(DBAPIError):
                    async with services.sessions.begin() as session:
                        await set_tenant_context(session, fixture.organizations[0])
                        session.add(SourceColumnPolicy(id=uuid4(), **(base | fields)))
            assert first.membership_id == fixture.memberships[0]

    asyncio.run(run())


def test_bad_policy_is_never_partially_applied_and_can_be_explicitly_revoked() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            policy_store(fixture, services) as (catalogs, policies),
        ):
            source, _, published = await prepare(fixture, services, catalogs)
            args = arguments(fixture, source, published)
            with pytest.raises(CatalogPolicyRejected):
                await policies.grant(
                    **(args | dict(selection=(RelationColumns(PARENT, ("a", "must_not_leak")),)))
                )
            assert await audit_count(fixture, SourceAction.COLUMNS_CHANGED) == 0
            state = await policies.grant(**args)
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    update(SourceColumnPolicy)
                    .where(SourceColumnPolicy.id == state.id)
                    .values(policy_payload=b"must_not_leak")
                )
            with pytest.raises(CatalogPolicyRejected) as error:
                await policies.read_metadata(fixture.identity(), source.id)
            assert "must_not_leak" not in str(error.value)
            revoked = await policies.revoke(
                fixture.identity(), source.id, state.id, expected_revision=1
            )
            assert not revoked.enabled
            with pytest.raises(AccessDenied):
                await policies.read_metadata(fixture.identity(), source.id)

    asyncio.run(run())
