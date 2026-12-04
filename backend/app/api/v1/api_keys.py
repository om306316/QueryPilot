from uuid import UUID

from fastapi import APIRouter, HTTPException, Request, Response

from backend.app.api.v1.auth import Mutation, Resources
from backend.app.api.v1.organizations import authenticated_identity
from backend.app.schemas.api_keys import KeyCreate, KeyData, KeyIssued, KeyList, KeyRotate
from backend.app.schemas.common import Envelope, ErrorEnvelope, Meta
from backend.app.security.api_keys import APIKeyService
from backend.app.security.authorization import AccessDenied, Permission
from backend.app.security.key_policy import APIKeyConflict

router = APIRouter(
    prefix="/api/v1/api-keys",
    tags=["api-keys"],
    responses={status: {"model": ErrorEnvelope} for status in (401, 403, 409, 422, 429, 503)},
)


@router.post("", status_code=201, response_model=Envelope[KeyIssued])
async def create(payload: KeyCreate, request: Request, auth: Mutation) -> Envelope[KeyIssued]:
    identity = await authenticated_identity(request, auth)
    try:
        issued = await APIKeyService(auth.database).create(
            identity,
            payload.name,
            frozenset(Permission(scope) for scope in payload.scopes),
            lifetime_days=payload.lifetime_days,
        )
    except AccessDenied:
        raise HTTPException(403) from None
    except APIKeyConflict:
        raise HTTPException(409) from None
    return Envelope(
        data=KeyIssued(key=KeyData.model_validate(issued.key), secret=issued.secret),
        meta=Meta(request_id=request.state.request_id),
    )


@router.get("", response_model=Envelope[KeyList])
async def current(request: Request, auth: Resources) -> Envelope[KeyList]:
    identity = await authenticated_identity(request, auth)
    try:
        rows = await APIKeyService(auth.database).list_current(identity)
    except AccessDenied:
        raise HTTPException(403) from None
    except APIKeyConflict:
        raise HTTPException(409) from None
    return Envelope(
        data=KeyList(items=[KeyData.model_validate(row) for row in rows]),
        meta=Meta(request_id=request.state.request_id),
    )


@router.post("/{key_id}/rotate", response_model=Envelope[KeyIssued])
async def rotate(
    key_id: UUID, payload: KeyRotate, request: Request, auth: Mutation
) -> Envelope[KeyIssued]:
    identity = await authenticated_identity(request, auth)
    try:
        issued = await APIKeyService(auth.database).rotate(
            identity, key_id, payload.expected_revision
        )
    except AccessDenied:
        raise HTTPException(403) from None
    except APIKeyConflict:
        raise HTTPException(409) from None
    return Envelope(
        data=KeyIssued(key=KeyData.model_validate(issued.key), secret=issued.secret),
        meta=Meta(request_id=request.state.request_id),
    )


@router.delete("/{key_id}", status_code=204)
async def revoke(key_id: UUID, request: Request, auth: Mutation) -> Response:
    identity = await authenticated_identity(request, auth)
    try:
        await APIKeyService(auth.database).revoke(identity, key_id)
    except AccessDenied:
        raise HTTPException(403) from None
    return Response(status_code=204)
