from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request

from backend.app.api.v1.auth import Mutation, Resources
from backend.app.api.v1.organizations import authenticated_identity
from backend.app.connectors.catalog_document import CatalogDocumentRejected
from backend.app.schemas.catalogs import (
    CatalogColumnGrantInput,
    CatalogColumnPolicyData,
    CatalogMetadataData,
)
from backend.app.schemas.common import Envelope, ErrorEnvelope, Meta
from backend.app.security.authorization import AccessDenied
from backend.app.security.catalog_columns import CatalogPolicyRejected
from backend.app.security.source_policy import SourceConflict, SourceScope
from backend.app.services.column_policy import ColumnPolicyService

router = APIRouter(
    prefix="/api/v1/data-sources",
    tags=["catalog-metadata"],
    responses={status: {"model": ErrorEnvelope} for status in (401, 403, 404, 409, 422, 429, 503)},
)


def catalog_service(request: Request) -> ColumnPolicyService:
    service: ColumnPolicyService | None = getattr(request.app.state, "catalogs", None)
    if service is None:
        raise HTTPException(404)
    return service


Catalogs = Annotated[ColumnPolicyService, Depends(catalog_service)]


@router.get("/{source_id}/catalog", response_model=Envelope[CatalogMetadataData])
async def metadata(
    source_id: UUID, request: Request, auth: Resources, service: Catalogs
) -> Envelope[CatalogMetadataData]:
    identity = await authenticated_identity(request, auth)
    try:
        result = await service.read_metadata(identity, source_id)
    except AccessDenied:
        raise HTTPException(403) from None
    except SourceConflict:
        raise HTTPException(409) from None
    except (CatalogPolicyRejected, CatalogDocumentRejected):
        raise HTTPException(503) from None
    return Envelope(
        data=CatalogMetadataData.model_validate(result),
        meta=Meta(request_id=request.state.request_id),
    )


@router.post(
    "/{source_id}/catalog/column-policies", response_model=Envelope[CatalogColumnPolicyData]
)
async def grant_columns(
    source_id: UUID,
    payload: CatalogColumnGrantInput,
    request: Request,
    auth: Mutation,
    service: Catalogs,
) -> Envelope[CatalogColumnPolicyData]:
    identity = await authenticated_identity(request, auth)
    try:
        result = await service.grant(
            identity,
            source_id,
            payload.membership_id,
            SourceScope.CATALOG_READ,
            payload.selected_columns(),
            expected_revision=payload.expected_revision,
            expected_eligibility_revision=payload.expected_eligibility_revision,
            expected_catalog_version_id=payload.expected_catalog_version_id,
        )
    except AccessDenied:
        raise HTTPException(403) from None
    except SourceConflict:
        raise HTTPException(409) from None
    except CatalogPolicyRejected:
        raise HTTPException(422) from None
    except CatalogDocumentRejected:
        raise HTTPException(503) from None
    return Envelope(
        data=CatalogColumnPolicyData.model_validate(result),
        meta=Meta(request_id=request.state.request_id),
    )


@router.delete(
    "/{source_id}/catalog/column-policies/{policy_id}",
    response_model=Envelope[CatalogColumnPolicyData],
)
async def revoke_columns(
    source_id: UUID,
    policy_id: UUID,
    request: Request,
    auth: Mutation,
    service: Catalogs,
    expected_revision: Annotated[int, Query(ge=1)],
) -> Envelope[CatalogColumnPolicyData]:
    identity = await authenticated_identity(request, auth)
    try:
        result = await service.revoke(
            identity,
            source_id,
            policy_id,
            expected_revision=expected_revision,
            expected_scope=SourceScope.CATALOG_READ,
        )
    except AccessDenied:
        raise HTTPException(403) from None
    except SourceConflict:
        raise HTTPException(409) from None
    return Envelope(
        data=CatalogColumnPolicyData.model_validate(result),
        meta=Meta(request_id=request.state.request_id),
    )
