import asyncio
import hashlib
from contextlib import asynccontextmanager
from dataclasses import replace
from unittest.mock import AsyncMock
from uuid import uuid4

import pytest
from sqlalchemy import func, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.connectors.catalog_document import encode_catalog_document
from backend.app.connectors.postgres_catalog import (
    DiscoveredCatalog,
    DiscoveredColumn,
    DiscoveredRelation,
    RelationName,
)
from backend.app.models import AuditEvent, Membership, SchemaVersion, SourceCatalogHead, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.api_keys import APIKeyService
from backend.app.security.authorization import AccessDenied, Permission, Role, VerifiedIdentity
from backend.app.security.memberships import MembershipService
from backend.app.security.source_policy import SourceAction, SourceConflict, SourceScope
from backend.app.security.tenant_scope import set_tenant_context
from backend.app.services.schema_catalog import PublishedCatalog, SchemaCatalogService
from backend.app.services.source_grants import SourceGrantService
from backend.tests.tenant_database import DATABASE_URL, Fixture, database
from backend.tests.test_catalog_document import sized_catalog
from backend.tests.test_source_store_postgres import Store, registration, store

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


def document(type_name: str = "bigint"):
    return encode_catalog_document(
        DiscoveredCatalog(
            (
                DiscoveredRelation(
                    RelationName("commerce", "orders"),
                    (DiscoveredColumn("id", type_name, False),),
                    ("id",),
                ),
            ),
            (),
        )
    )


@asynccontextmanager
async def catalog_store(fixture: Fixture, services: Store):
    async with async_sessionmaker(fixture.engine).begin() as session:
        await session.execute(text(f"GRANT INSERT ON schema_versions TO {fixture.quoted_role}"))
        await session.execute(
            text(
                "GRANT SELECT (id, organization_id, source_id, revision) ON schema_versions "
                f"TO {fixture.quoted_role}"
            )
        )
        await session.execute(
            text(f"GRANT SELECT, INSERT ON source_catalog_heads TO {fixture.quoted_role}")
        )
        await session.execute(
            text(f"GRANT UPDATE (version_id) ON source_catalog_heads TO {fixture.quoted_role}")
        )
    yield SchemaCatalogService(services.sessions)


async def grant_catalog(fixture: Fixture, services: Store, source_id, index: int = 0):
    grants = SourceGrantService(services.sessions)
    await grants.change(
        fixture.identity(index),
        source_id,
        fixture.memberships[index],
        SourceScope.CATALOG_READ,
        enabled=True,
        expected_revision=0,
        expected_membership_revision=1,
        expected_source_revision=1,
    )
    return await grants.authorize(fixture.identity(index), source_id, SourceScope.CATALOG_READ)


async def counts(fixture: Fixture, source_id) -> tuple[int, int]:
    async with async_sessionmaker(fixture.engine).begin() as session:
        versions = await session.scalar(
            select(func.count())
            .select_from(SchemaVersion)
            .where(SchemaVersion.source_id == source_id)
        )
        audits = await session.scalar(
            select(func.count())
            .select_from(AuditEvent)
            .where(
                AuditEvent.organization_id == fixture.organizations[0],
                AuditEvent.action == SourceAction.CATALOG_PUBLISHED,
            )
        )
        return versions, audits


def test_publication_is_atomic_versioned_audited_and_does_not_invalidate_source_grants() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as catalogs,
        ):
            identity = fixture.identity()
            source = await services.service.register(identity, registration())
            fence = await grant_catalog(fixture, services, source.id)
            assert await catalogs.head_revision(identity, source.id) == 0
            receipts = []
            documents = [document(), document("integer")]
            for revision, value in enumerate(documents):
                receipts.append(
                    await catalogs.publish(
                        identity, source.id, value, expected_fence=fence, expected_revision=revision
                    )
                )
            assert [receipt.revision for receipt in receipts] == [1, 2]
            assert all(
                receipt.source_revision == 1
                and receipt.credential_version_id == source.credential_version_id
                and not hasattr(receipt, "payload")
                for receipt in receipts
            )
            assert await catalogs.head_revision(identity, source.id) == 2
            assert await counts(fixture, source.id) == (2, 2)
            assert (
                await SourceGrantService(services.sessions).authorize(
                    identity, source.id, SourceScope.CATALOG_READ
                )
                == fence
            )
            async with async_sessionmaker(fixture.engine).begin() as session:
                versions = list(
                    await session.scalars(
                        select(SchemaVersion)
                        .where(SchemaVersion.source_id == source.id)
                        .order_by(SchemaVersion.revision)
                    )
                )
                assert [version.payload for version in versions] == [d.payload for d in documents]
                assert [version.content_sha256 for version in versions] == [
                    d.content_sha256 for d in documents
                ]
                head = await session.get(SourceCatalogHead, (fixture.organizations[0], source.id))
                assert head is not None and head.version_id == receipts[-1].id
            with pytest.raises(DBAPIError):
                async with services.sessions.begin() as session:
                    await set_tenant_context(session, identity.organization_id)
                    await session.execute(select(SchemaVersion.payload))

    asyncio.run(run())


@pytest.mark.parametrize("existing", [0, 1])
def test_audit_failure_rolls_back_both_new_versions_and_head_changes(
    existing: int, monkeypatch: pytest.MonkeyPatch
) -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as catalogs,
        ):
            identity = fixture.identity()
            source = await services.service.register(identity, registration())
            fence = await grant_catalog(fixture, services, source.id)
            arguments = dict(
                identity=identity, source_id=source.id, document=document(), expected_fence=fence
            )
            if existing:
                await catalogs.publish(**arguments, expected_revision=0)
            with monkeypatch.context() as patch:
                patch.setattr(
                    AuditRepository, "record", AsyncMock(side_effect=RuntimeError("audit"))
                )
                with pytest.raises(RuntimeError, match="audit"):
                    await catalogs.publish(**arguments, expected_revision=existing)
            assert await counts(fixture, source.id) == (existing, existing)
            assert await catalogs.head_revision(identity, source.id) == existing
            assert (
                await catalogs.publish(**arguments, expected_revision=existing)
            ).revision == existing + 1

    asyncio.run(run())


def test_concurrent_publication_has_one_winner_without_an_orphan_or_lost_audit() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as catalogs,
        ):
            source = await services.service.register(fixture.identity(), registration())
            fence = await grant_catalog(fixture, services, source.id)

            async def publish():
                return await catalogs.publish(
                    fixture.identity(),
                    source.id,
                    document(),
                    expected_fence=fence,
                    expected_revision=0,
                )

            outcomes = await asyncio.gather(publish(), publish(), return_exceptions=True)
            assert sum(isinstance(outcome, PublishedCatalog) for outcome in outcomes) == 1
            assert sum(isinstance(outcome, SourceConflict) for outcome in outcomes) == 1
            assert await counts(fixture, source.id) == (1, 1)
            assert await catalogs.head_revision(fixture.identity(), source.id) == 1

    asyncio.run(run())


@pytest.mark.parametrize("change", ["grant", "membership", "credential", "user"])
def test_stale_discovery_fences_cannot_publish_after_changes_or_explicit_regrant(
    change: str,
) -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as catalogs,
        ):
            identity = fixture.identity()
            source = await services.service.register(identity, registration())
            grants = SourceGrantService(services.sessions)
            old = await grant_catalog(fixture, services, source.id)
            await catalogs.publish(
                identity, source.id, document(), expected_fence=old, expected_revision=0
            )
            member_revision = source_revision = 1
            grant_revision = 1
            if change == "credential":
                await services.service.rotate(
                    identity, source.id, registration().credentials, expected_revision=1
                )
                source_revision = 2
            elif change == "membership":
                await MembershipService(services.sessions).change(
                    identity,
                    fixture.memberships[0],
                    role=Role.ADMIN,
                    enabled=True,
                    expected_revision=1,
                )
                member_revision = 2
            elif change == "grant":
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
            else:
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        update(User).where(User.id == identity.user_id).values(auth_revision=2)
                    )
                with pytest.raises(AccessDenied):
                    await catalogs.publish(
                        identity, source.id, document(), expected_fence=old, expected_revision=1
                    )
                identity = replace(identity, auth_revision=2)
            if change != "user":
                with pytest.raises(AccessDenied):
                    await catalogs.publish(
                        identity, source.id, document(), expected_fence=old, expected_revision=1
                    )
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
            with pytest.raises(SourceConflict):
                await catalogs.publish(
                    identity, source.id, document(), expected_fence=old, expected_revision=1
                )
            assert await counts(fixture, source.id) == (1, 1)
            current = await grants.authorize(identity, source.id, SourceScope.CATALOG_READ)
            published = await catalogs.publish(
                identity, source.id, document(), expected_fence=current, expected_revision=1
            )
            assert published.revision == 2 and published.source_revision == source_revision
            assert published.credential_version_id == current.credential_version_id
            assert await counts(fixture, source.id) == (2, 2)

    asyncio.run(run())


def test_publication_requires_live_admin_and_catalog_eligibility_not_a_key_or_query_grant() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as catalogs,
        ):
            identity = fixture.identity()
            source = await services.service.register(identity, registration())
            foreign = await services.service.register(fixture.identity(1), registration())
            grants = SourceGrantService(services.sessions)
            with pytest.raises(AccessDenied):
                await catalogs.head_revision(identity, source.id)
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
            query_fence = await grants.authorize(identity, source.id, SourceScope.QUERY_EXECUTE)
            with pytest.raises(AccessDenied):
                await catalogs.publish(
                    identity, source.id, document(), expected_fence=query_fence, expected_revision=0
                )
            fence = await grant_catalog(fixture, services, source.id)
            with pytest.raises(SourceConflict):
                await catalogs.publish(
                    identity, source.id, document(), expected_fence=query_fence, expected_revision=0
                )
            with pytest.raises(AccessDenied):
                await catalogs.head_revision(identity, foreign.id)
            key = await APIKeyService(services.sessions).create(
                identity, "Synthetic catalog ceiling", frozenset({Permission.READ_ORGANIZATION})
            )
            limited = await APIKeyService(services.sessions).authenticate(key.secret)
            with pytest.raises(AccessDenied):
                await catalogs.publish(
                    limited, source.id, document(), expected_fence=fence, expected_revision=0
                )
            member_id = uuid4()
            async with async_sessionmaker(fixture.engine).begin() as session:
                session.add(
                    Membership(
                        id=member_id,
                        organization_id=identity.organization_id,
                        user_id=fixture.users[1],
                        role="ANALYST",
                    )
                )
            await grants.change(
                identity,
                source.id,
                member_id,
                SourceScope.CATALOG_READ,
                enabled=True,
                expected_revision=0,
                expected_membership_revision=1,
                expected_source_revision=1,
            )
            analyst = VerifiedIdentity(fixture.users[1], identity.organization_id)
            analyst_fence = await grants.authorize(analyst, source.id, SourceScope.CATALOG_READ)
            with pytest.raises(AccessDenied):
                await catalogs.publish(
                    analyst,
                    source.id,
                    document(),
                    expected_fence=analyst_fence,
                    expected_revision=0,
                )
            with pytest.raises(AccessDenied):
                await catalogs.head_revision(analyst, source.id)
            assert await counts(fixture, source.id) == (0, 0)

    asyncio.run(run())


def test_schema_versions_and_heads_enforce_rls_and_same_source_credential_and_creator() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as catalogs,
        ):
            source = await services.service.register(fixture.identity(), registration())
            other = await services.service.register(fixture.identity(), registration())
            foreign = await services.service.register(fixture.identity(1), registration())
            receipts = []
            for index, value in enumerate((source, foreign)):
                fence = await grant_catalog(fixture, services, value.id, index)
                receipts.append(
                    await catalogs.publish(
                        fixture.identity(index),
                        value.id,
                        document(),
                        expected_fence=fence,
                        expected_revision=0,
                    )
                )
            async with services.sessions.begin() as session:
                assert list(await session.scalars(select(SchemaVersion.id))) == []
                assert list(await session.scalars(select(SourceCatalogHead.version_id))) == []
                await set_tenant_context(session, fixture.organizations[1])
                assert list(await session.scalars(select(SchemaVersion.id))) == [receipts[1].id]
                assert list(await session.scalars(select(SourceCatalogHead.version_id))) == [
                    receipts[1].id
                ]
            base = dict(
                organization_id=fixture.organizations[0],
                source_id=source.id,
                credential_version_id=source.credential_version_id,
                creator_membership_id=fixture.memberships[0],
                revision=2,
                source_revision=1,
                payload=document().payload,
                content_sha256=document().content_sha256,
            )
            invalid = [
                dict(credential_version_id=other.credential_version_id),
                dict(credential_version_id=foreign.credential_version_id),
                dict(source_id=foreign.id, credential_version_id=foreign.credential_version_id),
                dict(creator_membership_id=fixture.memberships[1]),
                dict(
                    organization_id=fixture.organizations[1],
                    source_id=foreign.id,
                    credential_version_id=foreign.credential_version_id,
                    creator_membership_id=fixture.memberships[1],
                ),
            ]
            for fields in invalid:
                with pytest.raises(DBAPIError):
                    async with services.sessions.begin() as session:
                        await set_tenant_context(session, fixture.organizations[0])
                        session.add(SchemaVersion(id=uuid4(), **(base | fields)))
            with pytest.raises(DBAPIError):
                async with services.sessions.begin() as session:
                    await set_tenant_context(session, fixture.organizations[0])
                    await session.execute(
                        update(SourceCatalogHead)
                        .where(SourceCatalogHead.source_id == source.id)
                        .values(version_id=receipts[1].id)
                    )

    asyncio.run(run())


def test_database_history_is_immutable_and_heads_cannot_repeat_rewind_skip_or_move() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as catalogs,
        ):
            identity = fixture.identity()
            source = await services.service.register(identity, registration())
            other = await services.service.register(identity, registration())
            fence = await grant_catalog(fixture, services, source.id)
            receipts = [
                await catalogs.publish(
                    identity,
                    source.id,
                    document(),
                    expected_fence=fence,
                    expected_revision=revision,
                )
                for revision in range(2)
            ]
            async with async_sessionmaker(fixture.engine).begin() as session:
                await session.execute(
                    text(
                        "GRANT UPDATE, DELETE, TRUNCATE ON schema_versions, source_catalog_heads "
                        f"TO {fixture.quoted_role}"
                    )
                )
                await session.execute(
                    text(
                        "GRANT TRUNCATE ON source_column_policies, metric_versions, "
                        "metric_approvals, metric_model_consents, model_issued_effects, "
                        "model_key_resolutions, metric_plan_records, source_row_mappings, "
                        "source_row_mapping_revocations, query_reservations, "
                        "source_probe_issued_effects, source_probe_credential_resolutions, "
                        "source_probe_estimate_records, source_probe_driver_observations, "
                        "source_cost_authorizations, source_select_issued_effects, "
                        "source_select_credential_resolutions, source_result_records "
                        f"TO {fixture.quoted_role}"
                    )
                )
            # Include FK dependents so FK preflight cannot mask the immutable trigger.
            for statement in (
                "UPDATE schema_versions SET revision=revision WHERE false",
                "DELETE FROM schema_versions WHERE false",
                "DELETE FROM source_catalog_heads WHERE false",
                "TRUNCATE schema_versions, source_catalog_heads, source_column_policies, "
                "metric_versions, metric_approvals, metric_model_consents, "
                "model_issued_effects, model_key_resolutions, metric_plan_records, "
                "source_row_mappings, source_row_mapping_revocations, query_reservations, "
                "source_probe_issued_effects, source_probe_credential_resolutions, "
                "source_probe_estimate_records, source_probe_driver_observations, "
                "source_cost_authorizations, source_select_issued_effects, "
                "source_select_credential_resolutions, source_result_records",
            ):
                with pytest.raises(DBAPIError, match="schema history cannot"):
                    async with services.sessions.begin() as session:
                        await set_tenant_context(session, identity.organization_id)
                        await session.execute(text(statement))
            for receipt in receipts:
                with pytest.raises(DBAPIError, match="advance by one"):
                    async with services.sessions.begin() as session:
                        await set_tenant_context(session, identity.organization_id)
                        await session.execute(
                            update(SourceCatalogHead)
                            .where(SourceCatalogHead.source_id == source.id)
                            .values(version_id=receipt.id)
                        )
            value = document()
            skipped = uuid4()
            async with services.sessions.begin() as session:
                await set_tenant_context(session, identity.organization_id)
                session.add(
                    SchemaVersion(
                        id=skipped,
                        organization_id=identity.organization_id,
                        source_id=source.id,
                        credential_version_id=source.credential_version_id,
                        creator_membership_id=fixture.memberships[0],
                        revision=4,
                        source_revision=1,
                        payload=value.payload,
                        content_sha256=value.content_sha256,
                    )
                )
            with pytest.raises(DBAPIError, match="advance by one"):
                async with services.sessions.begin() as session:
                    await set_tenant_context(session, identity.organization_id)
                    await session.execute(
                        update(SourceCatalogHead)
                        .where(SourceCatalogHead.source_id == source.id)
                        .values(version_id=skipped)
                    )
            with pytest.raises(DBAPIError, match="source cannot change"):
                async with services.sessions.begin() as session:
                    await set_tenant_context(session, identity.organization_id)
                    await session.execute(
                        update(SourceCatalogHead)
                        .where(SourceCatalogHead.source_id == source.id)
                        .values(source_id=other.id)
                    )
            first = uuid4()
            async with services.sessions.begin() as session:
                await set_tenant_context(session, identity.organization_id)
                session.add(
                    SchemaVersion(
                        id=first,
                        organization_id=identity.organization_id,
                        source_id=other.id,
                        credential_version_id=other.credential_version_id,
                        creator_membership_id=fixture.memberships[0],
                        revision=2,
                        source_revision=1,
                        payload=value.payload,
                        content_sha256=value.content_sha256,
                    )
                )
            with pytest.raises(DBAPIError, match="advance by one"):
                async with services.sessions.begin() as session:
                    await set_tenant_context(session, identity.organization_id)
                    session.add(
                        SourceCatalogHead(
                            organization_id=identity.organization_id,
                            source_id=other.id,
                            version_id=first,
                        )
                    )
            assert await catalogs.head_revision(identity, source.id) == 2

    asyncio.run(run())


def test_database_rejects_bad_hash_oversize_empty_and_out_of_budget_records() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services),
        ):
            source = await services.service.register(fixture.identity(), registration())
            value = document()
            base = dict(
                organization_id=fixture.organizations[0],
                source_id=source.id,
                credential_version_id=source.credential_version_id,
                creator_membership_id=fixture.memberships[0],
                revision=1,
                source_revision=1,
                payload=value.payload,
                content_sha256=value.content_sha256,
            )
            for fields in (
                dict(content_sha256="0" * 64),
                dict(payload=b"", content_sha256=hashlib.sha256(b"").hexdigest()),
                dict(
                    payload=b"a" * 1048577,
                    content_sha256=hashlib.sha256(b"a" * 1048577).hexdigest(),
                ),
                dict(revision=0),
                dict(revision=21),
            ):
                with pytest.raises(DBAPIError):
                    async with services.sessions.begin() as session:
                        await set_tenant_context(session, fixture.organizations[0])
                        session.add(SchemaVersion(id=uuid4(), **(base | fields)))

    asyncio.run(run())


def test_exact_one_mib_canonical_document_survives_real_postgres_publication() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as catalogs,
        ):
            identity = fixture.identity()
            source = await services.service.register(identity, registration())
            fence = await grant_catalog(fixture, services, source.id)
            maximum = encode_catalog_document(sized_catalog(1_048_576))
            receipt = await catalogs.publish(
                identity, source.id, maximum, expected_fence=fence, expected_revision=0
            )
            async with async_sessionmaker(fixture.engine).begin() as session:
                stored = await session.get(SchemaVersion, receipt.id)
                assert stored is not None and stored.payload == maximum.payload
                assert len(stored.payload) == 1_048_576
                assert stored.content_sha256 == maximum.content_sha256

    asyncio.run(run())


def test_twenty_version_lifetime_ceiling_never_evicts_or_overwrites_history() -> None:
    async def run() -> None:
        async with (
            database() as fixture,
            store(fixture) as services,
            catalog_store(fixture, services) as catalogs,
        ):
            identity = fixture.identity()
            source = await services.service.register(identity, registration())
            fence = await grant_catalog(fixture, services, source.id)
            for revision in range(20):
                result = await catalogs.publish(
                    identity,
                    source.id,
                    document(),
                    expected_fence=fence,
                    expected_revision=revision,
                )
                assert result.revision == revision + 1
            with pytest.raises(SourceConflict):
                await catalogs.publish(
                    identity, source.id, document(), expected_fence=fence, expected_revision=20
                )
            assert await counts(fixture, source.id) == (20, 20)
            assert await catalogs.head_revision(identity, source.id) == 20

    asyncio.run(run())
