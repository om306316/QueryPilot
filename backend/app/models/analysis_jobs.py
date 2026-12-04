from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, Integer, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class AnalysisJob(Base):
    __tablename__ = "analysis_jobs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "id"],
            [
                "analysis_requests.organization_id",
                "analysis_requests.creator_membership_id",
                "analysis_requests.id",
            ],
            name="fk_job_same_request_owner",
        ),
        CheckConstraint(
            "status IN ('queued', 'running', 'cancel_requested', 'cancelled', "
            "'failed', 'expired', 'uncertain')",
            name="ck_analysis_job_status",
        ),
        CheckConstraint("revision >= 1", name="ck_analysis_job_revision"),
        CheckConstraint(
            "deadline_at > created_at AND deadline_at <= created_at + interval '300 seconds'",
            name="ck_analysis_job_deadline",
        ),
        CheckConstraint(
            "(lease_token IS NULL) = (lease_expires_at IS NULL)",
            name="ck_analysis_job_lease_pair",
        ),
        CheckConstraint(
            "lease_expires_at IS NULL OR "
            "(lease_expires_at > created_at AND lease_expires_at <= deadline_at)",
            name="ck_analysis_job_lease_window",
        ),
        CheckConstraint(
            "finished_at IS NULL OR finished_at >= created_at",
            name="ck_analysis_job_finish_time",
        ),
        CheckConstraint(
            "(reason IS NULL) = (finished_at IS NULL)", name="ck_analysis_job_reason_pair"
        ),
        CheckConstraint(
            "(status = 'queued' AND lease_token IS NULL AND finished_at IS NULL "
            "AND reason IS NULL) OR "
            "(status IN ('running', 'cancel_requested') AND lease_token IS NOT NULL "
            "AND finished_at IS NULL AND reason IS NULL) OR "
            "(status = 'cancelled' AND finished_at IS NOT NULL AND reason = 'owner_cancelled') OR "
            "(status = 'failed' AND lease_token IS NOT NULL AND finished_at IS NOT NULL "
            "AND reason = 'worker_failure') OR "
            "(status = 'expired' AND lease_token IS NULL AND finished_at IS NOT NULL "
            "AND reason = 'job_deadline') OR "
            "(status = 'uncertain' AND lease_token IS NOT NULL AND finished_at IS NOT NULL "
            "AND reason = 'lease_expired')",
            name="ck_analysis_job_state",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    status: Mapped[str] = mapped_column(String(24))
    revision: Mapped[int] = mapped_column(Integer)
    lease_token: Mapped[UUID | None] = mapped_column(Uuid)
    lease_expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    deadline_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    reason: Mapped[str | None] = mapped_column(String(24))
