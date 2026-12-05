from typing import Literal

from pydantic import BaseModel


class Meta(BaseModel):
    request_id: str
    next_cursor: str | None = None


class Envelope[T](BaseModel):
    data: T
    meta: Meta


class ErrorDetail(BaseModel):
    code: str
    message: str


class ErrorEnvelope(BaseModel):
    error: ErrorDetail
    meta: Meta


class HealthData(BaseModel):
    status: Literal["ok", "ready", "not_ready"]


class PlatformData(BaseModel):
    name: Literal["QueryPilot"] = "QueryPilot"
    version: str
    milestone: Literal["foundation"] = "foundation"
    analytics_available: Literal[False] = False
    authentication_available: bool = False
    source_registration_available: bool = False
    catalog_metadata_available: bool = False
    question_submission_available: bool = False
    intake_registration_available: bool = False
    semantic_catalog_available: bool = False
