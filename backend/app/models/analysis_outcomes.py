from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class IntakeCheckpoint(Base):
    __tablename__ = "intake_checkpoints"
    __table_args__ = (
        UniqueConstraint("job_id", name="uq_intake_checkpoint_job"),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "job_id", "lease_token"],
            [
                "analysis_jobs.organization_id",
                "analysis_jobs.creator_membership_id",
                "analysis_jobs.id",
                "analysis_jobs.lease_token",
            ],
            name="fk_intake_checkpoint_same_job_lease",
        ),
        CheckConstraint(
            "status IN ('candidate', 'clarification', 'rejected', 'unsupported', 'failed')",
            name="ck_intake_checkpoint_status",
        ),
        CheckConstraint("model_calls BETWEEN 0 AND 2", name="ck_intake_checkpoint_calls"),
        CheckConstraint(
            "known_input_tokens BETWEEN 0 AND 200000000", name="ck_intake_checkpoint_input"
        ),
        CheckConstraint(
            "known_output_tokens BETWEEN 0 AND 8192", name="ck_intake_checkpoint_output"
        ),
        CheckConstraint("envelope_version = 1", name="ck_intake_checkpoint_envelope"),
        CheckConstraint("octet_length(nonce) = 12", name="ck_intake_checkpoint_nonce"),
        CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400",
            name="ck_intake_checkpoint_ciphertext",
        ),
        CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384",
            name="ck_intake_checkpoint_wrapped_key",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    job_id: Mapped[UUID] = mapped_column(Uuid)
    lease_token: Mapped[UUID] = mapped_column(Uuid)
    status: Mapped[str] = mapped_column(String(16))
    model_calls: Mapped[int] = mapped_column(Integer)
    known_input_tokens: Mapped[int] = mapped_column(Integer)
    known_output_tokens: Mapped[int] = mapped_column(Integer)
    fully_observed: Mapped[bool] = mapped_column(Boolean)
    key_id: Mapped[str] = mapped_column(String(255))
    envelope_version: Mapped[int] = mapped_column(Integer)
    wrapped_key: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
