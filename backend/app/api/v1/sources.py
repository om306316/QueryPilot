from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from backend.app.api.v1.auth import Mutation, Resources
from backend.app.api.v1.organizations import authenticated_identity
from backend.app.connectors.credentials import CredentialProtectionError
from backend.app.connectors.network import SourceNetworkDenied
from backend.app.schemas.common import Envelope, ErrorEnvelope, Meta
from backend.app.schemas.sources import SourceData, SourceList, SourceRotateInput
from backend.app.security.authorization import AccessDenied
from backend.app.security.source_policy import SourceConflict
from backend.app.services.source_credentials import (
    PostgresSourceRegistration,
    SourceCredentialService,
)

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
