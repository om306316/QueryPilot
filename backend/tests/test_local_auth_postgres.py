import asyncio
from unittest.mock import AsyncMock
from uuid import UUID, uuid4

import httpx
import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from backend.app.api.v1.auth import AuthResources, resources
from backend.app.main import create_app
from backend.app.models import AuditEvent, AuthSession, LocalCredential, Membership, User
from backend.app.security.authorization import AccessDenied, VerifiedIdentity
from backend.app.security.local_auth import LocalAuthService
from backend.app.security.runtime_role import require_restricted_auth_role
from backend.app.security.sessions import InvalidSession
from backend.tests.tenant_database import DATABASE_URL, database
from backend.tests.test_foundation import Readiness, settings

pytestmark = pytest.mark.skipif(
    not DATABASE_URL, reason="Requires a migrated, disposable PostgreSQL database with CREATEROLE"
)


class Allow:
    async def consume(self, subject: str) -> int:
        return 0


def test_registration_login_cookies_refresh_and_cross_tenant_denial() -> None:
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
            config = settings(local_auth_enabled=True, auth_origin="https://test")
            app = create_app(config, Readiness(True))
            auth = AuthResources(config, service, Allow(), sessions)
            app.dependency_overrides[resources] = lambda: auth
            email = f"synthetic-{uuid4().hex}@example.com"
            try:
                await require_restricted_auth_role(engine)
                with pytest.raises(RuntimeError):
                    await require_restricted_auth_role(fixture.engine)
                async with app.router.lifespan_context(app):
                    async with httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=app), base_url="https://test"
                    ) as client:
                        csrf = (await client.get("/api/v1/auth/csrf")).json()["data"]["csrf_token"]
                        headers = {"Origin": "https://test", "X-CSRF-Token": csrf}
                        registration = {
                            "email": email.upper(),
                            "password": "a long synthetic password",
                            "organization_name": "Synthetic local authentication",
                        }
                        response = await client.post(
                            "/api/v1/auth/register", json=registration, headers=headers
                        )
                        assert response.status_code == 201
                        data = response.json()["data"]
                        assert data["role"] == "ADMIN"
                        assert registration["password"] not in response.text
                        for cookie in response.headers.get_list("set-cookie"):
                            assert "HttpOnly" in cookie and "Secure" in cookie
                            assert "SameSite=strict" in cookie and "Domain=" not in cookie
                            assert cookie.startswith("__Host-")
                        access = client.cookies.get("__Host-qp_access")
                        first_refresh = client.cookies.get("__Host-qp_refresh")
                        assert (await client.get("/api/v1/auth/me")).json()["data"] == data
                        duplicate = await client.post(
                            "/api/v1/auth/register", json=registration, headers=headers
                        )
                        assert duplicate.status_code == 409
                        login = {
                            "email": email,
                            "password": registration["password"],
                            "organization_id": data["organization_id"],
                        }
                        assert (
                            await client.post("/api/v1/auth/login", json=login, headers=headers)
                        ).status_code == 200
                        current = await client.get(
                            "/api/v1/organizations/current",
                            headers={"X-Organization-ID": str(fixture.organizations[0])},
                        )
                        assert current.json()["data"]["id"] == data["organization_id"]
                        preview = await client.get("/api/v1/organizations/current/members/preview")
                        assert preview.status_code == 200
                        assert [row["user_id"] for row in preview.json()["data"]["items"]] == [
                            data["user_id"]
                        ]
                        member_path = "/api/v1/organizations/current/members/"
                        own_member = preview.json()["data"]["items"][0]
                        change = {"role": "VIEWER", "enabled": True, "expected_revision": 1}
                        assert (
                            await client.patch(member_path + own_member["id"], json=change)
                        ).status_code == 403
                        assert (
                            await client.patch(
                                member_path + own_member["id"], json=change, headers=headers
                            )
                        ).status_code == 409
                        assert (
                            await client.patch(
                                member_path + str(fixture.memberships[0]),
                                json=change,
                                headers=headers,
                            )
                        ).status_code == 403
                        target_user, target_member = uuid4(), uuid4()
                        async with async_sessionmaker(fixture.engine).begin() as session:
                            session.add(
                                User(id=target_user, email=f"{target_user.hex}@example.invalid")
                            )
                            await session.flush()
                            session.add(
                                Membership(
                                    id=target_member,
                                    user_id=target_user,
                                    organization_id=UUID(data["organization_id"]),
                                    role="VIEWER",
                                )
                            )
                        changed = await client.patch(
                            member_path + str(target_member),
                            json={**change, "role": "ANALYST"},
                            headers=headers,
                        )
                        assert changed.status_code == 200
                        assert changed.json()["data"]["role"] == "ANALYST"
                        assert changed.json()["data"]["revision"] == 2
                        assert (
                            await client.patch(
                                member_path + str(target_member), json=change, headers=headers
                            )
                        ).status_code == 409
                        recent = await client.get("/api/v1/organizations/current/audit/recent")
                        assert recent.status_code == 200
                        assert {"auth.register", "auth.login"} <= {
                            row["action"] for row in recent.json()["data"]["items"]
                        }
                        async with async_sessionmaker(fixture.engine).begin() as session:
                            session.add_all(
                                AuditEvent(
                                    organization_id=UUID(data["organization_id"]),
                                    actor_membership_id=UUID(
                                        preview.json()["data"]["items"][0]["id"]
                                    ),
                                    action="test.preview",
                                    outcome="allowed",
                                )
                                for _ in range(26)
                            )
                            await session.execute(
                                update(Membership)
                                .where(Membership.user_id == UUID(data["user_id"]))
                                .values(role="VIEWER")
                            )
                        assert (await client.get("/api/v1/auth/me")).json()["data"][
                            "role"
                        ] == "VIEWER"
                        assert (
                            await client.get("/api/v1/organizations/current/members/preview")
                        ).status_code == 403
                        assert (
                            await client.get("/api/v1/organizations/current/audit/recent")
                        ).status_code == 403
                        assert (
                            await client.get("/api/v1/organizations/current")
                        ).status_code == 200
                        async with async_sessionmaker(fixture.engine).begin() as session:
                            await session.execute(
                                update(Membership)
                                .where(Membership.user_id == UUID(data["user_id"]))
                                .values(role="ADMIN")
                            )
                        bounded = await client.get("/api/v1/organizations/current/audit/recent")
                        assert len(bounded.json()["data"]["items"]) == 25
                        assert bounded.json()["data"]["has_more"] is True
                        for changes in (
                            {"password": "an incorrect long password"},
                            {"email": f"missing-{uuid4().hex}@example.com"},
                            {"organization_id": str(fixture.organizations[0])},
                        ):
                            denied = await client.post(
                                "/api/v1/auth/login", json={**login, **changes}, headers=headers
                            )
                            assert denied.status_code == 401
                            assert denied.json()["error"]["code"] == "HTTP_401"
                        refreshed = await client.post("/api/v1/auth/refresh", headers=headers)
                        assert refreshed.status_code == 200
                        assert (
                            await client.post("/api/v1/auth/logout", headers=headers)
                        ).status_code == 204
                        assert (await client.get("/api/v1/auth/me")).status_code == 401
                        assert client.cookies.get("__Host-qp_access") is None
                        assert client.cookies.get("__Host-qp_refresh") is None
                        assert access is not None and first_refresh is not None
                        # Registration issued an independent session family.
                        await service.sessions.logout(first_refresh)
                        with pytest.raises(InvalidSession):
                            await service.sessions.authenticate(access)
                        admin = async_sessionmaker(fixture.engine)
                        async with admin.begin() as session:
                            user = await session.scalar(select(User).where(User.email == email))
                            assert user is not None
                            credential = await session.get(LocalCredential, user.id)
                            assert credential is not None
                            assert credential.password_hash.startswith("$argon2id$")
                            assert registration["password"] not in credential.password_hash
                            identity = VerifiedIdentity(user.id, UUID(data["organization_id"]))
                            await session.execute(
                                update(User).where(User.id == user.id).values(auth_revision=2)
                            )
                        with pytest.raises(AccessDenied):
                            await service.sessions.issue(identity)
                        fresh = await service.login(
                            email, registration["password"], UUID(data["organization_id"])
                        )
                        assert (
                            await service.sessions.authenticate(fresh.access_token)
                        ).auth_revision == 2
                        async with admin.begin() as session:
                            await session.execute(
                                update(User).where(User.email == email).values(enabled=False)
                            )
                        with pytest.raises(InvalidSession):
                            await service.sessions.authenticate(fresh.access_token)
                        with pytest.raises(AccessDenied):
                            await service.login(
                                email, registration["password"], UUID(data["organization_id"])
                            )
                        async with admin() as session:
                            actions = set(
                                await session.scalars(
                                    select(AuditEvent.action)
                                    .join(
                                        Membership, Membership.id == AuditEvent.actor_membership_id
                                    )
                                    .where(Membership.user_id == UUID(data["user_id"]))
                                )
                            )
                            assert {
                                "auth.register",
                                "auth.login",
                                "auth.refresh",
                                "auth.logout",
                            } <= actions
            finally:
                await engine.dispose()
                async with async_sessionmaker(fixture.engine).begin() as session:
                    user = await session.scalar(select(User).where(User.email == email))
                    if user is not None:
                        await session.execute(
                            delete(AuthSession).where(AuthSession.user_id == user.id)
                        )
                        # Keep committed immutable audit and synthetic actors until DB disposal.

    asyncio.run(run())


def test_password_change_requires_proof_and_atomically_revokes_sessions(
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
            service = LocalAuthService(sessions)
            config = settings(local_auth_enabled=True, auth_origin="https://test")
            app = create_app(config, Readiness(True))
            auth = AuthResources(config, service, Allow(), sessions)
            app.dependency_overrides[resources] = lambda: auth
            email = f"synthetic-{uuid4().hex}@example.com"
            original = "an original synthetic password"
            replacement = "a replacement synthetic password"
            try:
                async with app.router.lifespan_context(app):
                    async with httpx.AsyncClient(
                        transport=httpx.ASGITransport(app=app),
                        base_url="https://test",
                    ) as client:
                        csrf = (await client.get("/api/v1/auth/csrf")).json()["data"]["csrf_token"]
                        headers = {"Origin": "https://test", "X-CSRF-Token": csrf}
                        registered = await client.post(
                            "/api/v1/auth/register",
                            headers=headers,
                            json={
                                "email": email,
                                "password": original,
                                "organization_name": "Synthetic password lifecycle",
                            },
                        )
                        assert registered.status_code == 201
                        data = registered.json()["data"]
                        identity = VerifiedIdentity(
                            UUID(data["user_id"]), UUID(data["organization_id"])
                        )
                        access = client.cookies.get("__Host-qp_access")
                        assert access is not None
                        payload = {"current_password": original, "new_password": replacement}
                        assert (
                            await client.post(
                                "/api/v1/auth/password",
                                json=payload,
                            )
                        ).status_code == 403
                        denied = await client.post(
                            "/api/v1/auth/password",
                            headers=headers,
                            json={
                                **payload,
                                "current_password": "an incorrect synthetic password",
                            },
                        )
                        assert denied.status_code == 401
                        invalid = await client.post(
                            "/api/v1/auth/password",
                            headers=headers,
                            json={
                                **payload,
                                "new_password": "tiny",
                            },
                        )
                        assert invalid.status_code == 422
                        assert original not in invalid.text and "tiny" not in invalid.text
                        async with async_sessionmaker(fixture.engine).begin() as session:
                            await session.execute(
                                text(f"REVOKE INSERT ON audit_events FROM {fixture.quoted_role}")
                            )
                        with pytest.raises(DBAPIError):
                            await service.change_password(identity, original, replacement)
                        assert await service.sessions.authenticate(access) == identity
                        async with async_sessionmaker(fixture.engine).begin() as session:
                            await session.execute(
                                text(f"GRANT INSERT ON audit_events TO {fixture.quoted_role}")
                            )
                        with monkeypatch.context() as failure:
                            failure.setattr(
                                "backend.app.security.local_auth.record_auth_event",
                                AsyncMock(
                                    side_effect=RuntimeError("Synthetic final audit failure")
                                ),
                            )
                            with pytest.raises(RuntimeError, match="Synthetic final audit failure"):
                                await service.change_password(identity, original, replacement)
                        assert await service.sessions.authenticate(access) == identity
                        changed = await client.post(
                            "/api/v1/auth/password",
                            headers=headers,
                            json=payload,
                        )
                        assert changed.status_code == 204
                        assert client.cookies.get("__Host-qp_access") is None
                        assert client.cookies.get("__Host-qp_refresh") is None
                        with pytest.raises(InvalidSession):
                            await service.sessions.authenticate(access)
                        with pytest.raises(AccessDenied):
                            await service.login(email, original, identity.organization_id)
                        fresh = await service.login(email, replacement, identity.organization_id)
                        assert (
                            await service.sessions.authenticate(fresh.access_token)
                        ).auth_revision == 2
                        async with async_sessionmaker(fixture.engine)() as session:
                            actions = list(
                                await session.scalars(
                                    select(AuditEvent.action).where(
                                        AuditEvent.resource_id == identity.user_id,
                                    )
                                )
                            )
                            assert sorted(actions) == [
                                "auth.password.changed",
                                "auth.sessions.revoked",
                            ]
            finally:
                await engine.dispose()
                async with async_sessionmaker(fixture.engine).begin() as session:
                    user = await session.scalar(select(User).where(User.email == email))
                    if user is not None:
                        await session.execute(
                            delete(AuthSession).where(AuthSession.user_id == user.id)
                        )

    asyncio.run(run())
