import asyncio
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import func, select, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.models import AuditEvent, Membership, SourceGrant, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.api_keys import APIKeyService
from backend.app.security.authorization import AccessDenied, Permission, Role, VerifiedIdentity
from backend.app.security.memberships import MembershipService
from backend.app.security.source_policy import SourceAction, SourceConflict, SourceScope
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.source_grants import SourceGrantService
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_source_store_postgres import registration, store

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


def test_source_grants_are_explicit_scoped_audited_and_revision_checked(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        async with database() as fixture, store(fixture) as services:
            grants = SourceGrantService(services.sessions)
            source = await services.service.register(fixture.identity(), registration())
            arguments = dict(
                identity=fixture.identity(),
                source_id=source.id,
                membership_id=fixture.memberships[0],
                scope=SourceScope.QUERY_EXECUTE,
                expected_membership_revision=1,
                expected_source_revision=1,
            )
            # Organization administrators do not implicitly gain source-query eligibility.
            with pytest.raises(AccessDenied):
                await grants.authorize(fixture.identity(), source.id, SourceScope.QUERY_EXECUTE)
            grant = await grants.change(**arguments, enabled=True, expected_revision=0)
            fence = await grants.authorize(fixture.identity(), source.id, SourceScope.QUERY_EXECUTE)
            assert (
                fence.grant == grant and fence.credential_version_id == source.credential_version_id
            )
            with pytest.raises(AccessDenied):
                await grants.authorize(fixture.identity(), source.id, SourceScope.CATALOG_READ)
            with pytest.raises(SourceConflict):
                await grants.change(**arguments, enabled=False, expected_revision=0)
            with monkeypatch.context() as patch:
                patch.setattr(
                    AuditRepository, "record", AsyncMock(side_effect=RuntimeError("audit"))
                )
                with pytest.raises(RuntimeError, match="audit"):
                    await grants.change(**arguments, enabled=False, expected_revision=1)
            assert (
                await grants.authorize(fixture.identity(), source.id, SourceScope.QUERY_EXECUTE)
                == fence
            )
            revoked = await grants.change(**arguments, enabled=False, expected_revision=1)
            assert revoked.revision == 2 and not revoked.enabled
            with pytest.raises(AccessDenied):
                await grants.authorize(fixture.identity(), source.id, SourceScope.QUERY_EXECUTE)
            assert await grants.list_grants(fixture.identity(), source.id) == [revoked]
            async with async_sessionmaker(fixture.engine).begin() as session:
                assert (
                    await session.scalar(
                        select(func.count())
                        .select_from(AuditEvent)
                        .where(
                            AuditEvent.organization_id == fixture.organizations[0],
                            AuditEvent.action == SourceAction.GRANT_CHANGED,
                        )
                    )
                    == 2
                )

    asyncio.run(run())


def test_source_or_membership_changes_never_revive_grants_and_viewers_cannot_query() -> None:
    async def run() -> None:
        async with database() as fixture, store(fixture) as services:
            owners = async_sessionmaker(fixture.engine)
            member_id = uuid4()
            async with owners.begin() as session:
                session.add(
                    Membership(
                        id=member_id,
                        organization_id=fixture.organizations[0],
                        user_id=fixture.users[1],
                        role="VIEWER",
                    )
                )
            viewer = VerifiedIdentity(fixture.users[1], fixture.organizations[0])
            grants = SourceGrantService(services.sessions)
            members = MembershipService(services.sessions)
            source = await services.service.register(fixture.identity(), registration())

            async def change(
                grant_revision: int,
                member_revision: int = 1,
                source_revision: int = 1,
                *,
                scope: SourceScope = SourceScope.CATALOG_READ,
                enabled: bool = True,
            ):
                return await grants.change(
                    fixture.identity(),
                    source.id,
                    member_id,
                    scope,
                    enabled=enabled,
                    expected_revision=grant_revision,
                    expected_membership_revision=member_revision,
                    expected_source_revision=source_revision,
                )

            with pytest.raises(AccessDenied):
                await change(0, scope=SourceScope.QUERY_EXECUTE)
            await change(0)
            await grants.authorize(viewer, source.id, SourceScope.CATALOG_READ)
            with pytest.raises(AccessDenied):
                await grants.change(
                    viewer,
                    source.id,
                    member_id,
                    SourceScope.CATALOG_READ,
                    enabled=True,
                    expected_revision=1,
                    expected_membership_revision=1,
                    expected_source_revision=1,
                )
            await members.change(
                fixture.identity(), member_id, role=Role.ANALYST, enabled=True, expected_revision=1
            )
            with pytest.raises(AccessDenied):
                await grants.authorize(viewer, source.id, SourceScope.CATALOG_READ)
            with pytest.raises(SourceConflict):
                await change(1)
            await change(1, member_revision=2)
            await grants.authorize(viewer, source.id, SourceScope.CATALOG_READ)
            await members.change(
                fixture.identity(), member_id, role=Role.ANALYST, enabled=False, expected_revision=2
            )
            # Even a disabled membership's stale grant can be explicitly revoked.
            await change(2, member_revision=3, enabled=False)
            await members.change(
                fixture.identity(), member_id, role=Role.ANALYST, enabled=True, expected_revision=3
            )
            with pytest.raises(AccessDenied):
                await grants.authorize(viewer, source.id, SourceScope.CATALOG_READ)
            await change(3, member_revision=4)
            await services.service.rotate(
                fixture.identity(),
                source.id,
                registration().credentials,
                expected_revision=1,
            )
            with pytest.raises(AccessDenied):
                await grants.authorize(viewer, source.id, SourceScope.CATALOG_READ)
            with pytest.raises(SourceConflict):
                await change(4, member_revision=4)
            await change(4, member_revision=4, source_revision=2)
            await grants.authorize(viewer, source.id, SourceScope.CATALOG_READ)
            await services.service.revoke(fixture.identity(), source.id, expected_revision=2)
            with pytest.raises(AccessDenied):
                await grants.authorize(viewer, source.id, SourceScope.CATALOG_READ)

    asyncio.run(run())


def test_source_grants_enforce_tenant_fks_rls_live_identity_and_key_capability_ceiling() -> None:
    async def run() -> None:
        async with database() as fixture, store(fixture) as services:
            grants = SourceGrantService(services.sessions)
            source = await services.service.register(fixture.identity(), registration())
            foreign = await services.service.register(fixture.identity(1), registration())

            async def change(identity, source_id=source.id, member=fixture.memberships[0]):
                return await grants.change(
                    identity,
                    source_id,
                    member,
                    SourceScope.CATALOG_READ,
                    enabled=True,
                    expected_revision=0,
                    expected_membership_revision=1,
                    expected_source_revision=1,
                )

            await change(fixture.identity())
            with pytest.raises(AccessDenied):
                await change(fixture.identity(), member=fixture.memberships[1])
            with pytest.raises(AccessDenied):
                await change(fixture.identity(), source_id=foreign.id)
            with pytest.raises(AccessDenied):
                await grants.list_grants(fixture.identity(1), source.id)
            key = await APIKeyService(services.sessions).create(
                fixture.identity(),
                "Synthetic source ceiling",
                frozenset({Permission.READ_ORGANIZATION}),
            )
            limited = await APIKeyService(services.sessions).resolve(key.secret)
            assert limited is not None
            with pytest.raises(AccessDenied):
                await change(limited)
            with pytest.raises(AccessDenied):
                await grants.authorize(limited, source.id, SourceScope.CATALOG_READ)
            async with services.sessions.begin() as session:
                assert list(await session.scalars(select(SourceGrant))) == []
                await set_tenant_context(session, fixture.organizations[1])
                assert list(await session.scalars(select(SourceGrant))) == []
            for source_id, member_id, organization_id in (
                (foreign.id, fixture.memberships[0], fixture.organizations[0]),
                (source.id, fixture.memberships[1], fixture.organizations[0]),
                (foreign.id, fixture.memberships[1], fixture.organizations[1]),
            ):
                with pytest.raises(DBAPIError):
                    async with services.sessions.begin() as session:
                        await set_tenant_context(session, fixture.organizations[0])
                        session.add(
                            SourceGrant(
                                id=uuid4(),
                                organization_id=organization_id,
                                source_id=source_id,
                                membership_id=member_id,
                                scope="catalog.read",
                                enabled=True,
                                revision=1,
                                membership_revision=1,
                                source_revision=1,
                            )
                        )
            owners = async_sessionmaker(fixture.engine)
            async with owners.begin() as session:
                await session.execute(
                    update(Membership)
                    .where(
                        Membership.id == fixture.memberships[0],
                    )
                    .values(enabled=False, revision=2)
                )
            with pytest.raises(AccessDenied):
                await grants.authorize(fixture.identity(), source.id, SourceScope.CATALOG_READ)

    asyncio.run(run())


def test_concurrent_grant_creation_has_one_winner_without_lost_audit() -> None:
    async def run() -> None:
        async with database() as fixture, store(fixture) as services:
            grants = SourceGrantService(services.sessions)
            source = await services.service.register(fixture.identity(), registration())

            async def create():
                return await grants.change(
                    fixture.identity(),
                    source.id,
                    fixture.memberships[0],
                    SourceScope.CATALOG_READ,
                    enabled=True,
                    expected_revision=0,
                    expected_membership_revision=1,
                    expected_source_revision=1,
                )

            results = await asyncio.gather(create(), create(), return_exceptions=True)
            assert sum(isinstance(result, SourceConflict) for result in results) == 1
            assert len(await grants.list_grants(fixture.identity(), source.id)) == 1

    asyncio.run(run())


def test_source_grant_inventory_and_creation_enforce_the_exact_total_quota() -> None:
    async def run() -> None:
        async with database() as fixture, store(fixture) as services:
            grants = SourceGrantService(services.sessions)
            source = await services.service.register(fixture.identity(), registration())
            owners = async_sessionmaker(fixture.engine)
            members = []
            extra = uuid4()
            async with owners.begin() as session:
                for _ in range(499):
                    user = User(id=uuid4(), email=f"{uuid4().hex}@example.invalid")
                    session.add(user)
                    members.append(
                        Membership(
                            id=uuid4(),
                            user_id=user.id,
                            organization_id=fixture.organizations[0],
                            role="VIEWER",
                        )
                    )
                await session.flush()
                session.add_all(members)
                session.add(
                    Membership(
                        id=extra,
                        user_id=fixture.users[1],
                        organization_id=fixture.organizations[0],
                        role="VIEWER",
                    )
                )
                await session.flush()
                session.add_all(
                    SourceGrant(
                        id=uuid4(),
                        organization_id=fixture.organizations[0],
                        source_id=source.id,
                        membership_id=member.id,
                        scope=scope.value,
                        enabled=False,
                        revision=1,
                        membership_revision=1,
                        source_revision=1,
                    )
                    for member in members
                    for scope in SourceScope
                )
            for scope in SourceScope:
                await grants.change(
                    fixture.identity(),
                    source.id,
                    fixture.memberships[0],
                    scope,
                    enabled=True,
                    expected_revision=0,
                    expected_membership_revision=1,
                    expected_source_revision=1,
                )
            assert len(await grants.list_grants(fixture.identity(), source.id)) == 1000
            with pytest.raises(SourceConflict):
                await grants.change(
                    fixture.identity(),
                    source.id,
                    extra,
                    SourceScope.CATALOG_READ,
                    enabled=True,
                    expected_revision=0,
                    expected_membership_revision=1,
                    expected_source_revision=1,
                )
            # An out-of-band oversized inventory must not be silently truncated.
            async with owners.begin() as session:
                session.add(
                    SourceGrant(
                        id=uuid4(),
                        organization_id=fixture.organizations[0],
                        source_id=source.id,
                        membership_id=extra,
                        scope="catalog.read",
                        enabled=False,
                        revision=1,
                        membership_revision=1,
                        source_revision=1,
                    )
                )
            with pytest.raises(SourceConflict):
                await grants.list_grants(fixture.identity(), source.id)

    asyncio.run(run())
