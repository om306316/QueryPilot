import asyncio
import hashlib
from datetime import timedelta
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import httpx
import pytest
from sqlalchemy import select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.api.v1.auth import AuthResources, resources
from backend.app.main import create_app
from backend.app.models import APIKey, Membership, User
from backend.app.models.system import utcnow
from backend.app.repositories.audit import AuditRepository
from backend.app.security.api_keys import APIKeyService
from backend.app.security.authorization import (
    AccessDenied,
    Permission,
    Role,
    VerifiedIdentity,
    require_permission,
)
from backend.app.security.key_policy import APIKeyConflict, InvalidAPIKey
from backend.app.security.local_auth import LocalAuthService
from backend.app.security.memberships import MembershipService
from backend.app.security.sessions import InvalidSession, SessionService
from backend.app.security.tenant_scope import load_tenant_access, set_tenant_context
from backend.tests.tenant_database import DATABASE_URL, database, restrict
from backend.tests.test_foundation import Readiness, settings

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


class Allow:
    async def consume(self, subject: str) -> int:
        return 0


def test_http_keys_have_once_only_secrets_scopes_rotation_and_revocation() -> None:
    async def run() -> None:
        assert DATABASE_URL is not None
        async with database() as fixture:
            engine = create_async_engine(
                DATABASE_URL,
                hide_parameters=True,
                connect_args={"server_settings": {"role": fixture.role}},
            )
            sessions = async_sessionmaker(engine, expire_on_commit=False)
            service = LocalAuthService(sessions)
            keys = APIKeyService(sessions)
            config = settings(local_auth_enabled=True, auth_origin="https://test")
            app = create_app(config, Readiness(True))
            auth = AuthResources(config, service, Allow(), sessions)
            app.dependency_overrides[resources] = lambda: auth
            try:
                token = await service.sessions.issue(fixture.identity())
                foreign = await keys.create(
                    fixture.identity(1),
                    "Synthetic foreign key",
                    frozenset({Permission.READ_ORGANIZATION}),
                )
                async with app.router.lifespan_context(app):
                    transport = httpx.ASGITransport(app=app)
                    async with (
                        httpx.AsyncClient(transport=transport, base_url="https://test") as admin,
                        httpx.AsyncClient(transport=transport, base_url="https://test") as reader,
                    ):
                        admin.cookies.set("__Host-qp_access", token.access_token)
                        csrf = (await admin.get("/api/v1/auth/csrf")).json()["data"]["csrf_token"]
                        headers = {"Origin": "https://test", "X-CSRF-Token": csrf}
                        payload = {
                            "name": "Synthetic read key",
                            "scopes": ["organization.read"],
                            "lifetime_days": 1,
                        }
                        assert (
                            await admin.post("/api/v1/api-keys", json=payload)
                        ).status_code == 403
                        created = await admin.post(
                            "/api/v1/api-keys", json=payload, headers=headers
                        )
                        assert created.status_code == 201
                        data = created.json()["data"]
                        secret, key_id = data["secret"], UUID(data["key"]["id"])
                        listing = await admin.get("/api/v1/api-keys")
                        assert listing.status_code == 200 and secret not in listing.text
                        assert "secret" not in listing.json()["data"]["items"][0]
                        assert "digest" not in listing.json()["data"]["items"][0]
                        async with async_sessionmaker(fixture.engine).begin() as session:
                            stored = await session.get(APIKey, key_id)
                            assert stored is not None
                            assert (
                                stored.digest == hashlib.sha256(secret.encode("ascii")).hexdigest()
                            )
                        bearer = {"Authorization": f"Bearer {secret}"}
                        result = await reader.get(
                            "/api/v1/organizations/current",
                            headers={**bearer, "X-Organization-ID": str(fixture.organizations[1])},
                        )
                        assert result.json()["data"]["id"] == str(fixture.organizations[0])
                        for path in (
                            "/api/v1/organizations/current/members/preview",
                            "/api/v1/organizations/current/audit/recent",
                            "/api/v1/api-keys",
                        ):
                            assert (await reader.get(path, headers=bearer)).status_code == 403
                        assert (
                            await admin.get("/api/v1/organizations/current", headers=bearer)
                        ).status_code == 401
                        reader_csrf = (await reader.get("/api/v1/auth/csrf")).json()["data"][
                            "csrf_token"
                        ]
                        scoped_headers = {
                            **bearer,
                            "Origin": "https://test",
                            "X-CSRF-Token": reader_csrf,
                        }
                        assert (
                            await reader.post(
                                "/api/v1/api-keys", json=payload, headers=scoped_headers
                            )
                        ).status_code == 403
                        assert (
                            await reader.patch(
                                f"/api/v1/organizations/current/members/{fixture.memberships[0]}",
                                json={"role": "VIEWER", "enabled": True, "expected_revision": 1},
                                headers=scoped_headers,
                            )
                        ).status_code == 403
                        tampered = secret.replace(
                            fixture.organizations[0].hex, fixture.organizations[1].hex, 1
                        )
                        assert (
                            await reader.get(
                                "/api/v1/organizations/current",
                                headers={"Authorization": f"Bearer {tampered}"},
                            )
                        ).status_code == 401
                        assert (
                            await admin.delete(
                                f"/api/v1/api-keys/{foreign.key.id}", headers=headers
                            )
                        ).status_code == 403
                        rotated = await admin.post(
                            f"/api/v1/api-keys/{key_id}/rotate",
                            json={"expected_revision": 1},
                            headers=headers,
                        )
                        assert rotated.status_code == 200
                        assert rotated.json()["data"]["key"]["revision"] == 2
                        assert (
                            await reader.get("/api/v1/organizations/current", headers=bearer)
                        ).status_code == 401
                        assert (
                            await admin.post(
                                f"/api/v1/api-keys/{key_id}/rotate",
                                json={"expected_revision": 1},
                                headers=headers,
                            )
                        ).status_code == 409
                        bearer = {"Authorization": f"Bearer {rotated.json()['data']['secret']}"}
                        assert (
                            await reader.get("/api/v1/organizations/current", headers=bearer)
                        ).status_code == 200
                        for _ in range(2):
                            assert (
                                await admin.delete(f"/api/v1/api-keys/{key_id}", headers=headers)
                            ).status_code == 204
                        assert (
                            await reader.get("/api/v1/organizations/current", headers=bearer)
                        ).status_code == 401
            finally:
                await engine.dispose()

    asyncio.run(run())


def test_live_key_authorization_and_global_revocation() -> None:
    async def run() -> None:
        assert DATABASE_URL is not None
        async with database() as fixture:
            engine = create_async_engine(
                DATABASE_URL,
                hide_parameters=True,
                connect_args={"server_settings": {"role": fixture.role}},
            )
            sessions = async_sessionmaker(engine, expire_on_commit=False)
            keys, sessions_service = APIKeyService(sessions), SessionService(sessions)
            owners = async_sessionmaker(fixture.engine, expire_on_commit=False)
            try:
                issued = await keys.create(
                    fixture.identity(),
                    "Synthetic live authority",
                    frozenset({Permission.READ_ORGANIZATION, Permission.READ_AUDIT}),
                )
                assert issued.secret not in repr(issued)
                identity = await keys.authenticate(issued.secret)
                for operation in (sessions_service.issue, sessions_service.revoke_user):
                    with pytest.raises(InvalidSession):
                        await operation(identity)
                async with owners.begin() as session:
                    await restrict(session, fixture)
                    assert list(await session.scalars(select(APIKey))) == []
                    await set_tenant_context(session, fixture.organizations[1])
                    assert list(await session.scalars(select(APIKey))) == []
                async with owners.begin() as session:
                    await session.execute(
                        update(Membership)
                        .where(Membership.id == fixture.memberships[0])
                        .values(role="VIEWER")
                    )
                async with sessions.begin() as session:
                    access = await load_tenant_access(
                        session, await keys.authenticate(issued.secret)
                    )
                    require_permission(access, Permission.READ_ORGANIZATION)
                    with pytest.raises(AccessDenied):
                        require_permission(access, Permission.READ_AUDIT)
                async with owners.begin() as session:
                    await session.execute(
                        update(Membership)
                        .where(Membership.id == fixture.memberships[0])
                        .values(role="ADMIN")
                    )
                rotated = await keys.rotate(fixture.identity(), issued.key.id, 1)
                async with sessions.begin() as session:
                    with pytest.raises(AccessDenied):
                        await load_tenant_access(session, identity)
                await sessions_service.revoke_user(fixture.identity())
                with pytest.raises(InvalidAPIKey):
                    await keys.authenticate(rotated.secret)
                renewed_identity = VerifiedIdentity(
                    fixture.users[0], fixture.organizations[0], auth_revision=2
                )
                renewed = await keys.rotate(renewed_identity, issued.key.id, 2)
                assert (await keys.authenticate(renewed.secret)).auth_revision == 2
                async with owners.begin() as session:
                    await session.execute(
                        update(User).where(User.id == fixture.users[0]).values(enabled=False)
                    )
                with pytest.raises(InvalidAPIKey):
                    await keys.authenticate(renewed.secret)
            finally:
                await engine.dispose()

    asyncio.run(run())


def test_key_audit_failure_rolls_back_create_rotate_and_revoke(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def run() -> None:
        assert DATABASE_URL is not None
        async with database() as fixture:
            engine = create_async_engine(
                DATABASE_URL,
                hide_parameters=True,
                connect_args={"server_settings": {"role": fixture.role}},
            )
            sessions = async_sessionmaker(engine, expire_on_commit=False)
            keys = APIKeyService(sessions)
            scopes = frozenset({Permission.READ_ORGANIZATION})
            try:
                issued = await keys.create(fixture.identity(), "Synthetic rollback", scopes)
                with monkeypatch.context() as patch:
                    patch.setattr(
                        AuditRepository,
                        "record",
                        AsyncMock(side_effect=RuntimeError("audit failure")),
                    )
                    for operation in (
                        keys.create(fixture.identity(), "Synthetic failed create", scopes),
                        keys.rotate(fixture.identity(), issued.key.id, 1),
                        keys.revoke(fixture.identity(), issued.key.id),
                    ):
                        with pytest.raises(RuntimeError, match="audit failure"):
                            await operation
                assert len(await keys.list_current(fixture.identity())) == 1
                identity = await keys.authenticate(issued.secret)
                assert identity.credential_revision == 1
                with pytest.raises(APIKeyConflict):
                    await keys.rotate(fixture.identity(), issued.key.id, 2)
                async with async_sessionmaker(fixture.engine).begin() as session:
                    await session.execute(
                        update(APIKey)
                        .where(APIKey.id == issued.key.id)
                        .values(
                            created_at=utcnow() - timedelta(days=2),
                            expires_at=utcnow() - timedelta(days=1),
                        )
                    )
                with pytest.raises(InvalidAPIKey):
                    await keys.authenticate(issued.secret)
            finally:
                await engine.dispose()

    asyncio.run(run())


def test_membership_disable_permanently_revokes_only_its_keys() -> None:
    async def run() -> None:
        assert DATABASE_URL is not None
        async with database() as fixture:
            engine = create_async_engine(
                DATABASE_URL,
                hide_parameters=True,
                connect_args={"server_settings": {"role": fixture.role}},
            )
            sessions = async_sessionmaker(engine, expire_on_commit=False)
            keys, memberships = APIKeyService(sessions), MembershipService(sessions)
            owners = async_sessionmaker(fixture.engine, expire_on_commit=False)
            other_admin = uuid4()
            try:
                issued = await keys.create(
                    fixture.identity(),
                    "Synthetic disabled member",
                    frozenset({Permission.READ_ORGANIZATION}),
                )
                foreign = await keys.create(
                    fixture.identity(1),
                    "Synthetic other organization",
                    frozenset({Permission.READ_ORGANIZATION}),
                )
                async with owners.begin() as session:
                    session.add(
                        Membership(
                            id=other_admin,
                            user_id=fixture.users[1],
                            organization_id=fixture.organizations[0],
                            role="ADMIN",
                        )
                    )
                other_identity = VerifiedIdentity(fixture.users[1], fixture.organizations[0])
                with pytest.raises(InvalidAPIKey):
                    await keys.rotate(other_identity, issued.key.id, 1)
                for enabled, revision in ((False, 1), (True, 2)):
                    await memberships.change(
                        other_identity,
                        fixture.memberships[0],
                        role=Role.ADMIN,
                        enabled=enabled,
                        expected_revision=revision,
                    )
                    with pytest.raises(InvalidAPIKey):
                        await keys.authenticate(issued.secret)
                    await keys.authenticate(foreign.secret)
                old_identity = VerifiedIdentity(
                    fixture.users[0],
                    fixture.organizations[0],
                    1,
                    frozenset({Permission.READ_ORGANIZATION}),
                    issued.key.id,
                    1,
                )
                async with sessions.begin() as session:
                    with pytest.raises(AccessDenied):
                        await load_tenant_access(session, old_identity)
            finally:
                await engine.dispose()

    asyncio.run(run())


def test_key_schema_enforces_tenant_ownership_and_bounded_inventory() -> None:
    async def run() -> None:
        assert DATABASE_URL is not None
        async with database() as fixture:
            engine = create_async_engine(
                DATABASE_URL,
                hide_parameters=True,
                connect_args={"server_settings": {"role": fixture.role}},
            )
            sessions = async_sessionmaker(engine, expire_on_commit=False)
            owners = async_sessionmaker(fixture.engine, expire_on_commit=False)
            keys = APIKeyService(sessions)
            now = utcnow()

            def values() -> dict[str, object]:
                return {
                    "id": uuid4(),
                    "organization_id": fixture.organizations[0],
                    "creator_membership_id": fixture.memberships[0],
                    "name": "Synthetic quota",
                    "digest": hashlib.sha256(uuid4().bytes).hexdigest(),
                    "scopes": ["organization.read"],
                    "user_revision": 1,
                    "revision": 1,
                    "created_at": now,
                    "expires_at": now + timedelta(days=1),
                }

            try:
                async with owners.begin() as session:
                    flags = (
                        await session.execute(
                            text(
                                "SELECT relrowsecurity, relforcerowsecurity FROM pg_class "
                                "WHERE oid = 'api_keys'::regclass"
                            )
                        )
                    ).one()
                    assert tuple(flags) == (True, True)
                for invalid in (
                    {"creator_membership_id": fixture.memberships[1]},
                    {"scopes": ["api_keys.manage"]},
                ):
                    with pytest.raises(IntegrityError):
                        async with owners.begin() as session:
                            session.add(APIKey(**{**values(), **invalid}))
                async with owners.begin() as session:
                    session.add_all(APIKey(**values()) for _ in range(100))
                assert len(await keys.list_current(fixture.identity())) == 100
                with pytest.raises(APIKeyConflict):
                    await keys.create(
                        fixture.identity(),
                        "Synthetic over quota",
                        frozenset({Permission.READ_ORGANIZATION}),
                    )
            finally:
                await engine.dispose()

    asyncio.run(run())
