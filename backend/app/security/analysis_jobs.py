from dataclasses import dataclass, field
from datetime import datetime
from enum import StrEnum
from typing import Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

from backend.app.security.authorization import AccessDenied


class JobStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    CANCEL_REQUESTED = "cancel_requested"
    CANCELLED = "cancelled"
    FAILED = "failed"
    EXPIRED = "expired"
    UNCERTAIN = "uncertain"
    INTAKE_STOPPED = "intake_stopped"


class JobReason(StrEnum):
    OWNER_CANCELLED = "owner_cancelled"
    WORKER_FAILURE = "worker_failure"
    JOB_DEADLINE = "job_deadline"
    LEASE_EXPIRED = "lease_expired"
    INTAKE_BOUNDARY = "intake_boundary"


class JobAction(StrEnum):
    QUEUED = "analysis.job.queued"
    CLAIMED = "analysis.job.claimed"
    CANCEL_REQUESTED = "analysis.job.cancel_requested"
    CANCELLED = "analysis.job.cancelled"
    FAILED = "analysis.job.failed"
    EXPIRED = "analysis.job.expired"
    UNCERTAIN = "analysis.job.uncertain"
    INTAKE_STOPPED = "analysis.job.intake_stopped"


class JobUnavailable(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Analysis job is unavailable.")


class JobNotClaimable(Exception):
    def __init__(self) -> None:
        super().__init__("Analysis job cannot be claimed.")


class StaleJobLease(Exception):
    def __init__(self) -> None:
        super().__init__("Analysis job lease is unavailable or stale.")


class JobPolicy(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid")

    job_seconds: int = Field(default=300, ge=5, le=300)
    lease_seconds: int = Field(default=60, ge=1, le=60)
    max_model_calls: int = Field(default=2, ge=1, le=2)
    max_reported_tokens: int = Field(default=8192, ge=1, le=32768)

    @model_validator(mode="after")
    def lease_fits_job(self) -> Self:
        if self.lease_seconds > self.job_seconds:
            raise ValueError("Lease must fit the job deadline")
        return self


@dataclass(frozen=True)
class JobSnapshot:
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


@dataclass(frozen=True)
class JobLease:
    job_id: UUID
    token: UUID = field(repr=False)
    expires_at: datetime
