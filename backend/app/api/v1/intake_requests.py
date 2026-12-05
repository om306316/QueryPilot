from dataclasses import dataclass
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from backend.app.api.v1.auth import Mutation, Resources
from backend.app.api.v1.organizations import authenticated_identity
from backend.app.schemas.common import Envelope, ErrorEnvelope, Meta
from backend.app.security.analysis_jobs import JobReason, JobStatus
from backend.app.security.authorization import AccessDenied
from backend.app.services.analysis_requests import AnalysisRequestRegistry
from backend.app.services.intake_inventory import IntakeInventory

router = APIRouter(
    prefix="/api/v1",
    tags=["intake-requests"],
    responses={status: {"model": ErrorEnvelope} for status in (401, 403, 404, 422, 429, 503)},
)


@dataclass(frozen=True)
class IntakeResources:
    registry: AnalysisRequestRegistry
    inventory: IntakeInventory


def intake_resources(request: Request) -> IntakeResources:
    value: IntakeResources | None = getattr(request.app.state, "intake", None)
    if value is None:
        raise HTTPException(404)
    return value


Intake = Annotated[IntakeResources, Depends(intake_resources)]


class IntakeRequestData(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    question_id: UUID
    created_at: datetime


class IntakeJobData(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: UUID
    status: JobStatus
    revision: int
    created_at: datetime
    deadline_at: datetime
    lease_expires_at: datetime | None
    finished_at: datetime | None
    reason: JobReason | None
    max_model_calls: int
    max_reported_tokens: int


class IntakeSnapshotData(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    request: IntakeRequestData
    job: IntakeJobData | None


@router.post("/questions/{question_id}/requests", response_model=Envelope[IntakeRequestData])
async def register(
    question_id: UUID, request: Request, auth: Mutation, intake: Intake
) -> Envelope[IntakeRequestData]:
    identity = await authenticated_identity(request, auth)
    try:
        result = await intake.registry.register(identity, question_id)
    except AccessDenied:
        raise HTTPException(403) from None
    return Envelope(
        data=IntakeRequestData.model_validate(result),
        meta=Meta(request_id=request.state.request_id),
    )


@router.get("/intake-requests/{request_id}", response_model=Envelope[IntakeSnapshotData])
async def current(
    request_id: UUID, request: Request, auth: Resources, intake: Intake
) -> Envelope[IntakeSnapshotData]:
    identity = await authenticated_identity(request, auth)
    try:
        result = await intake.inventory.get(identity, request_id)
    except AccessDenied:
        raise HTTPException(403) from None
    return Envelope(
        data=IntakeSnapshotData.model_validate(result),
        meta=Meta(request_id=request.state.request_id),
    )
