from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from backend.app.api.v1.auth import Mutation, Resources
from backend.app.api.v1.organizations import authenticated_identity
from backend.app.connectors.credentials import CredentialProtectionError
from backend.app.connectors.network import SourceNetworkDenied
from backend.app.schemas.common import Envelope, ErrorEnvelope, Meta
from backend.app.schemas.sources import (
    SourceData,
    SourceGrantData,
    SourceGrantInput,
    SourceGrantList,
    SourceList,
    SourceRotateInput,
)
from backend.app.security.authorization import AccessDenied
from backend.app.security.source_policy import SourceConflict
from backend.app.services.source_credentials import (
    PostgresSourceRegistration,
    SourceCredentialService,
)
from backend.app.services.source_grants import SourceGrantService

router = APIRouter(
    prefix="/api/v1/data-sources",
    tags=["data-sources"],
    responses={status: {"model": ErrorEnvelope} for status in (401, 403, 404, 409, 422, 429, 503)},
)


def source_service(request: Request) -> SourceCredentialService:
    service: SourceCredentialService | None = getattr(request.app.state, "sources", None)
    if service is None:
        raise HTTPException(404)
    return service


Sources = Annotated[SourceCredentialService, Depends(source_service)]


@router.post("", status_code=201, response_model=Envelope[SourceData])
async def register(
    payload: PostgresSourceRegistration,
    request: Request,
    auth: Mutation,
    service: Sources,
) -> Envelope[SourceData]:
    identity = await authenticated_identity(request, auth)
    try:
        result = await service.register(identity, payload)
    except (AccessDenied, SourceNetworkDenied):
        raise HTTPException(403) from None
    except SourceConflict:
        raise HTTPException(409) from None
    except CredentialProtectionError:
        raise HTTPException(503) from None
    return Envelope(
        data=SourceData.model_validate(result), meta=Meta(request_id=request.state.request_id)
    )


@router.get("", response_model=Envelope[SourceList])
async def current(request: Request, auth: Resources, service: Sources) -> Envelope[SourceList]:
    identity = await authenticated_identity(request, auth)
    try:
        rows = await service.list_sources(identity)
    except AccessDenied:
        raise HTTPException(403) from None
    except SourceConflict:
        raise HTTPException(409) from None
    return Envelope(
        data=SourceList(items=[SourceData.model_validate(row) for row in rows]),
        meta=Meta(request_id=request.state.request_id),
    )


@router.post("/{source_id}/credentials", response_model=Envelope[SourceData])
async def rotate(
    source_id: UUID,
    payload: SourceRotateInput,
    request: Request,
    auth: Mutation,
    service: Sources,
) -> Envelope[SourceData]:
    identity = await authenticated_identity(request, auth)
    try:
        result = await service.rotate(
            identity,
            source_id,
            payload.credentials,
            expected_revision=payload.expected_revision,
        )
    except AccessDenied:
        raise HTTPException(403) from None
    except SourceConflict:
        raise HTTPException(409) from None
    except CredentialProtectionError:
        raise HTTPException(503) from None
    return Envelope(
        data=SourceData.model_validate(result), meta=Meta(request_id=request.state.request_id)
    )


@router.delete("/{source_id}", response_model=Envelope[SourceData])
async def revoke(
    source_id: UUID,
    request: Request,
    auth: Mutation,
    service: Sources,
    expected_revision: Annotated[int, Query(ge=1)],
) -> Envelope[SourceData]:
    identity = await authenticated_identity(request, auth)
    try:
        result = await service.revoke(identity, source_id, expected_revision=expected_revision)
    except AccessDenied:
        raise HTTPException(403) from None
    except SourceConflict:
        raise HTTPException(409) from None
    return Envelope(
        data=SourceData.model_validate(result), meta=Meta(request_id=request.state.request_id)
    )


@router.get("/{source_id}/grants", response_model=Envelope[SourceGrantList])
async def list_grants(
    source_id: UUID,
    request: Request,
    auth: Resources,
    _service: Sources,
) -> Envelope[SourceGrantList]:
    identity = await authenticated_identity(request, auth)
    try:
        rows = await SourceGrantService(auth.database).list_grants(identity, source_id)
    except AccessDenied:
        raise HTTPException(403) from None
    except SourceConflict:
        raise HTTPException(409) from None
    return Envelope(
        data=SourceGrantList(items=[SourceGrantData.model_validate(row) for row in rows]),
        meta=Meta(request_id=request.state.request_id),
    )


@router.post("/{source_id}/grants", response_model=Envelope[SourceGrantData])
async def change_grant(
    source_id: UUID,
    payload: SourceGrantInput,
    request: Request,
    auth: Mutation,
    _service: Sources,
) -> Envelope[SourceGrantData]:
    identity = await authenticated_identity(request, auth)
    try:
        result = await SourceGrantService(auth.database).change(
            identity,
            source_id,
            payload.membership_id,
            payload.scope,
            enabled=payload.enabled,
            expected_revision=payload.expected_revision,
            expected_membership_revision=payload.expected_membership_revision,
            expected_source_revision=payload.expected_source_revision,
        )
    except AccessDenied:
        raise HTTPException(403) from None
    except SourceConflict:
        raise HTTPException(409) from None
    return Envelope(
        data=SourceGrantData.model_validate(result), meta=Meta(request_id=request.state.request_id)
    )
