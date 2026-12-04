import secrets
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated

from email_validator import EmailNotValidError
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.core.config import Settings
from backend.app.repositories.organizations import OrganizationRepository
from backend.app.schemas.auth import (
    CsrfData,
    IdentityData,
    LoginInput,
    PasswordChangeInput,
    RegistrationInput,
)
from backend.app.schemas.common import Envelope, ErrorEnvelope, Meta
from backend.app.security.authorization import AccessDenied
from backend.app.security.local_auth import (
    InvalidOrganizationName,
    LocalAuthService,
    RegistrationConflict,
    normalize_email,
)
from backend.app.security.passwords import InvalidPassword
from backend.app.security.rate_limits import AbuseControlUnavailable, RateLimiter
from backend.app.security.sessions import RefreshStatus, SessionSecrets
from backend.app.security.tenant_scope import load_tenant_access

router = APIRouter(
    prefix="/api/v1/auth",
    tags=["authentication"],
    responses={
        401: {"model": ErrorEnvelope},
        403: {"model": ErrorEnvelope},
        404: {"model": ErrorEnvelope},
        409: {"model": ErrorEnvelope},
        422: {"model": ErrorEnvelope},
        429: {"model": ErrorEnvelope},
        503: {"model": ErrorEnvelope},
    },
)


@dataclass(frozen=True)
class AuthResources:
    settings: Settings
    service: LocalAuthService
    limiter: RateLimiter
    database: async_sessionmaker[AsyncSession]

    @property
    def secure(self) -> bool:
        return self.settings.auth_origin is not None and self.settings.auth_origin.startswith(
            "https://"
        )

    def cookie(self, name: str) -> str:
        return f"__Host-qp_{name}" if self.secure else f"qp_{name}"


def resources(request: Request) -> AuthResources:
    value: AuthResources | None = getattr(request.app.state, "auth", None)
    if value is None:
        raise HTTPException(404)
    return value


Resources = Annotated[AuthResources, Depends(resources)]


async def mutation(request: Request, auth: Resources) -> AuthResources:
    if request.headers.get("origin") != auth.settings.auth_origin:
        raise HTTPException(403)
    cookie = request.cookies.get(auth.cookie("csrf"), "")
    token = request.headers.get("x-csrf-token", "")
    if (
        len(cookie) != 43
        or len(token) != 43
        or not cookie.isascii()
        or not token.isascii()
        or not secrets.compare_digest(cookie, token)
    ):
        raise HTTPException(403)
    subject = request.client.host if request.client is not None else "unknown-peer"
    await enforce_limit(auth, f"peer:{subject}")
    return auth


Mutation = Annotated[AuthResources, Depends(mutation)]


async def enforce_limit(auth: AuthResources, subject: str) -> None:
    try:
        retry = await auth.limiter.consume(subject)
    except AbuseControlUnavailable:
        raise HTTPException(503) from None
    if retry:
        raise HTTPException(429, headers={"Retry-After": str(retry)})


def set_secrets(response: Response, auth: AuthResources, tokens: SessionSecrets) -> None:
    now = datetime.now(UTC)
    for kind, token, expiry in (
        ("access", tokens.access_token, tokens.access_expires_at),
        ("refresh", tokens.refresh_token, tokens.refresh_expires_at),
    ):
        response.set_cookie(
            auth.cookie(kind),
            token,
            max_age=max(0, int((expiry - now).total_seconds())),
            path="/",
            secure=auth.secure,
            httponly=True,
            samesite="strict",
        )


@router.get("/csrf", response_model=Envelope[CsrfData])
async def csrf(request: Request, response: Response, auth: Resources) -> Envelope[CsrfData]:
    token = secrets.token_urlsafe(32)
    response.set_cookie(
        auth.cookie("csrf"),
        token,
        max_age=3600,
        path="/",
        secure=auth.secure,
        httponly=True,
        samesite="strict",
    )
    return Envelope(data=CsrfData(csrf_token=token), meta=Meta(request_id=request.state.request_id))


@router.post("/register", status_code=201, response_model=Envelope[IdentityData])
async def register(
    payload: RegistrationInput, request: Request, response: Response, auth: Mutation
) -> Envelope[IdentityData]:
    try:
        canonical = normalize_email(payload.email)
    except EmailNotValidError:
        raise HTTPException(422) from None
    await enforce_limit(auth, f"account:{canonical}")
    try:
        tokens = await auth.service.register(
            canonical, payload.password.get_secret_value(), payload.organization_name
        )
    except (InvalidPassword, InvalidOrganizationName):
        raise HTTPException(422) from None
    except RegistrationConflict:
        raise HTTPException(409) from None
    set_secrets(response, auth, tokens)
    return await identity_response(request, auth, tokens.access_token)


@router.post("/login", response_model=Envelope[IdentityData])
async def login(
    payload: LoginInput, request: Request, response: Response, auth: Mutation
) -> Envelope[IdentityData]:
    try:
        canonical = normalize_email(payload.email)
    except EmailNotValidError:
        canonical = payload.email.casefold()
    await enforce_limit(auth, f"account:{canonical}")
    try:
        tokens = await auth.service.login(
            canonical, payload.password.get_secret_value(), payload.organization_id
        )
    except AccessDenied:
        raise HTTPException(401) from None
    set_secrets(response, auth, tokens)
    return await identity_response(request, auth, tokens.access_token)


@router.post("/refresh", response_model=Envelope[IdentityData])
async def refresh(request: Request, response: Response, auth: Mutation) -> Envelope[IdentityData]:
    result = await auth.service.sessions.refresh(request.cookies.get(auth.cookie("refresh"), ""))
    if result.status != RefreshStatus.ROTATED or result.secrets is None:
        raise HTTPException(401)
    set_secrets(response, auth, result.secrets)
    return await identity_response(request, auth, result.secrets.access_token)


@router.post("/logout", status_code=204)
async def logout(request: Request, auth: Mutation) -> Response:
    await auth.service.sessions.logout(request.cookies.get(auth.cookie("refresh"), ""))
    return clear_session_cookies(auth)


def clear_session_cookies(auth: AuthResources) -> Response:
    response = Response(status_code=204)
    for name in ("access", "refresh", "csrf"):
        response.delete_cookie(
            auth.cookie(name), path="/", secure=auth.secure, httponly=True, samesite="strict"
        )
    return response


@router.post("/logout-all", status_code=204)
async def logout_all(request: Request, auth: Mutation) -> Response:
    try:
        identity = await auth.service.sessions.authenticate(
            request.cookies.get(auth.cookie("access"), "")
        )
        await auth.service.sessions.revoke_user(identity)
    except AccessDenied:
        raise HTTPException(401) from None
    return clear_session_cookies(auth)


@router.post("/password", status_code=204)
async def change_password(
    payload: PasswordChangeInput, request: Request, auth: Mutation
) -> Response:
    try:
        identity = await auth.service.sessions.authenticate(
            request.cookies.get(auth.cookie("access"), "")
        )
        await auth.service.change_password(
            identity,
            payload.current_password.get_secret_value(),
            payload.new_password.get_secret_value(),
        )
    except AccessDenied:
        raise HTTPException(401) from None
    except InvalidPassword:
        raise HTTPException(422) from None
    return clear_session_cookies(auth)


async def identity_response(
    request: Request, auth: AuthResources, token: str
) -> Envelope[IdentityData]:
    try:
        identity = await auth.service.sessions.authenticate(token)
        async with auth.database.begin() as session:
            access = await load_tenant_access(session, identity)
            organization = await OrganizationRepository(session, access).current()
            data = IdentityData(
                user_id=access.user_id,
                organization_id=access.organization_id,
                role=access.role,
                organization_name=organization.name,
            )
    except AccessDenied:
        raise HTTPException(401) from None
    return Envelope(data=data, meta=Meta(request_id=request.state.request_id))


@router.get("/me", response_model=Envelope[IdentityData])
async def me(request: Request, auth: Resources) -> Envelope[IdentityData]:
    return await identity_response(request, auth, request.cookies.get(auth.cookie("access"), ""))
