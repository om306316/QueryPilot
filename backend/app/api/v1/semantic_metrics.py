from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Path, Request
from pydantic import BaseModel, ConfigDict, Field, StrictInt

from backend.app.api.v1.auth import Mutation, Resources
from backend.app.api.v1.organizations import authenticated_identity
from backend.app.connectors.catalog_document import CatalogDocumentRejected
from backend.app.schemas.common import Envelope, ErrorEnvelope, Meta
from backend.app.security.authorization import AccessDenied
from backend.app.security.catalog_columns import CatalogPolicyRejected
from backend.app.security.semantic_metrics import MetricDraft, MetricRejected
from backend.app.security.source_policy import SourceConflict
from backend.app.services.semantic_metrics import ApprovedMetric, SemanticMetricService

router = APIRouter(
    prefix="/api/v1/data-sources",
    tags=["semantic-metrics"],
    responses={status: {"model": ErrorEnvelope} for status in (401, 403, 404, 409, 422, 429, 503)},
)


def metric_service(request: Request) -> SemanticMetricService:
    service: SemanticMetricService | None = getattr(request.app.state, "semantic_metrics", None)
    if service is None:
        raise HTTPException(404)
    return service


Metrics = Annotated[SemanticMetricService, Depends(metric_service)]
Key = Annotated[str, Path(pattern=r"^[a-z][a-z0-9_]{0,62}$")]


class MetricDraftRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    definition: MetricDraft
    expected_revision: Annotated[StrictInt, Field(ge=0, lt=20)]
    expected_catalog_version_id: UUID


class MetricApprovalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    expected_revision: Annotated[StrictInt, Field(ge=1, le=20)]
    expected_catalog_version_id: UUID


class MetricReceiptData(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    source_id: UUID
    catalog_version_id: UUID
    key: str
    revision: int
    created_at: datetime


class ApprovedMetricData(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    version: MetricReceiptData
    approval_id: UUID
    definition: MetricDraft


class DraftMetricData(MetricReceiptData):
    state: Literal["draft"] = "draft"


@router.post("/{source_id}/metrics", response_model=Envelope[DraftMetricData], status_code=201)
async def draft(
    source_id: UUID,
    payload: MetricDraftRequest,
    request: Request,
    auth: Mutation,
    service: Metrics,
) -> Envelope[DraftMetricData]:
    identity = await authenticated_identity(request, auth)
    try:
        result = await service.draft(
            identity,
            source_id,
            payload.definition,
            expected_revision=payload.expected_revision,
            expected_catalog_version_id=payload.expected_catalog_version_id,
        )
    except AccessDenied:
        raise HTTPException(403) from None
    except SourceConflict:
        raise HTTPException(409) from None
    except MetricRejected:
        raise HTTPException(422) from None
    except (CatalogPolicyRejected, CatalogDocumentRejected):
        raise HTTPException(503) from None
    return Envelope(
        data=DraftMetricData.model_validate(result),
        meta=Meta(request_id=request.state.request_id),
    )


@router.post(
    "/{source_id}/metrics/{key}/versions/{version_id}/approve",
    response_model=Envelope[ApprovedMetricData],
)
async def approve(
    source_id: UUID,
    key: Key,
    version_id: UUID,
    payload: MetricApprovalRequest,
    request: Request,
    auth: Mutation,
    service: Metrics,
) -> Envelope[ApprovedMetricData]:
    identity = await authenticated_identity(request, auth)
    try:
        result = await service.approve(
            identity,
            source_id,
            key,
            version_id,
            expected_revision=payload.expected_revision,
            expected_catalog_version_id=payload.expected_catalog_version_id,
        )
    except AccessDenied:
        raise HTTPException(403) from None
    except SourceConflict:
        raise HTTPException(409) from None
    except (MetricRejected, CatalogPolicyRejected, CatalogDocumentRejected):
        raise HTTPException(503) from None
    return envelope(request, result)


@router.get("/{source_id}/metrics/{key}", response_model=Envelope[ApprovedMetricData])
async def read(
    source_id: UUID,
    key: Key,
    request: Request,
    auth: Resources,
    service: Metrics,
) -> Envelope[ApprovedMetricData]:
    identity = await authenticated_identity(request, auth)
    try:
        result = await service.read(identity, source_id, key)
    except AccessDenied:
        raise HTTPException(403) from None
    except (MetricRejected, CatalogPolicyRejected, CatalogDocumentRejected):
        raise HTTPException(503) from None
    return envelope(request, result)


def envelope(request: Request, result: ApprovedMetric) -> Envelope[ApprovedMetricData]:
    return Envelope(
        data=ApprovedMetricData.model_validate(result),
        meta=Meta(request_id=request.state.request_id),
    )
