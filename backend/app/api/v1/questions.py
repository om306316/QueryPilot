from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from backend.app.api.v1.auth import Mutation
from backend.app.api.v1.organizations import authenticated_identity
from backend.app.schemas.common import Envelope, ErrorEnvelope, Meta
from backend.app.security.analysis_questions import (
    QuestionCapacityExceeded,
    QuestionPayload,
    QuestionProtectionError,
)
from backend.app.security.authorization import AccessDenied
from backend.app.services.analysis_questions import QuestionWriter

router = APIRouter(
    prefix="/api/v1/questions",
    tags=["protected-questions"],
    responses={status: {"model": ErrorEnvelope} for status in (401, 403, 404, 409, 422, 429, 503)},
)


class QuestionReceiptData(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    created_at: datetime
    state: Literal["stored_only"] = "stored_only"


def question_writer(request: Request) -> QuestionWriter:
    writer: QuestionWriter | None = getattr(request.app.state, "question_writer", None)
    if writer is None:
        raise HTTPException(404)
    return writer


Questions = Annotated[QuestionWriter, Depends(question_writer)]


@router.post("", status_code=201, response_model=Envelope[QuestionReceiptData])
async def submit(
    payload: QuestionPayload,
    request: Request,
    auth: Mutation,
    writer: Questions,
) -> Envelope[QuestionReceiptData]:
    identity = await authenticated_identity(request, auth)
    try:
        receipt = await writer.create(identity, payload)
    except AccessDenied:
        raise HTTPException(403) from None
    except QuestionCapacityExceeded:
        raise HTTPException(409) from None
    except QuestionProtectionError:
        raise HTTPException(503) from None
    return Envelope(
        data=QuestionReceiptData.model_validate(receipt),
        meta=Meta(request_id=request.state.request_id),
    )
