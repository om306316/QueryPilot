from uuid import UUID

from fastapi import APIRouter, HTTPException, Request

from backend.app.api.v1.auth import Mutation, Resources
from backend.app.repositories.audit import AuditRepository
from backend.app.repositories.organizations import OrganizationRepository
from backend.app.schemas.common import Envelope, ErrorEnvelope, Meta
from backend.app.schemas.organization import (
    AuditData,
    AuditPreview,
    MemberData,
    MembersPreview,
    MemberUpdate,
    OrganizationData,
)
from backend.app.security.api_keys import APIKeyService
from backend.app.security.authorization import AccessDenied, Role, VerifiedIdentity
from backend.app.security.memberships import MembershipConflict, MembershipService
from backend.app.security.tenant_scope import load_tenant_access

router = APIRouter(
    prefix="/api/v1/organizations/current",
    tags=["organization"],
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


async def authenticated_identity(request: Request, auth: Resources) -> VerifiedIdentity:
    try:
        authorization = request.headers.get("authorization")
        if authorization is not None:
            if request.cookies.get(auth.cookie("access")):
                raise AccessDenied()
            scheme, separator, token = authorization.partition(" ")
            if not separator or scheme.casefold() != "bearer":
                raise AccessDenied()
            return await APIKeyService(auth.database).authenticate(token)
        return await auth.service.sessions.authenticate(
            request.cookies.get(auth.cookie("access"), "")
        )
    except AccessDenied:
        raise HTTPException(401) from None


@router.get("", response_model=Envelope[OrganizationData])
async def current(request: Request, auth: Resources) -> Envelope[OrganizationData]:
    identity = await authenticated_identity(request, auth)
    async with auth.database.begin() as session:
        try:
            access = await load_tenant_access(session, identity)
            organization = await OrganizationRepository(session, access).current()
        except AccessDenied:
            raise HTTPException(403) from None
        data = OrganizationData(
            id=organization.id, name=organization.name, created_at=organization.created_at
        )
    return Envelope(data=data, meta=Meta(request_id=request.state.request_id))


@router.get("/members/preview", response_model=Envelope[MembersPreview])
async def members(request: Request, auth: Resources) -> Envelope[MembersPreview]:
    identity = await authenticated_identity(request, auth)
    async with auth.database.begin() as session:
        try:
            access = await load_tenant_access(session, identity)
            rows = await OrganizationRepository(session, access).members(limit=26)
        except AccessDenied:
            raise HTTPException(403) from None
        data = MembersPreview(
            items=[
                MemberData(
                    id=row.id,
                    user_id=row.user_id,
                    role=Role(row.role),
                    enabled=row.enabled,
                    revision=row.revision,
                )
                for row in rows[:25]
            ],
            has_more=len(rows) > 25,
        )
    return Envelope(data=data, meta=Meta(request_id=request.state.request_id))


@router.patch("/members/{membership_id}", response_model=Envelope[MemberData])
async def change_member(
    membership_id: UUID, payload: MemberUpdate, request: Request, auth: Mutation
) -> Envelope[MemberData]:
    identity = await authenticated_identity(request, auth)
    try:
        member = await MembershipService(auth.database).change(
            identity,
            membership_id,
            role=payload.role,
            enabled=payload.enabled,
            expected_revision=payload.expected_revision,
        )
    except AccessDenied:
        raise HTTPException(403) from None
    except MembershipConflict:
        raise HTTPException(409) from None
    return Envelope(
        data=MemberData(
            id=member.id,
            user_id=member.user_id,
            role=member.role,
            enabled=member.enabled,
            revision=member.revision,
        ),
        meta=Meta(request_id=request.state.request_id),
    )


@router.get("/audit/recent", response_model=Envelope[AuditPreview])
async def audit(request: Request, auth: Resources) -> Envelope[AuditPreview]:
    identity = await authenticated_identity(request, auth)
    async with auth.database.begin() as session:
        try:
            access = await load_tenant_access(session, identity)
            rows = await AuditRepository(session, access).recent(limit=26)
        except AccessDenied:
            raise HTTPException(403) from None
        data = AuditPreview(
            items=[
                AuditData(
                    id=row.id,
                    actor_membership_id=row.actor_membership_id,
                    action=row.action,
                    outcome=row.outcome,
                    resource_id=row.resource_id,
                    created_at=row.created_at,
                )
                for row in rows[:25]
            ],
            has_more=len(rows) > 25,
        )
    return Envelope(data=data, meta=Meta(request_id=request.state.request_id))
