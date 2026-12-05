from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class ModelAttempt(Base):
    __tablename__ = "model_attempts"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "creator_membership_id", "id", name="uq_model_attempt_owner"
        ),
        UniqueConstraint("job_id", "number", name="uq_model_attempt_number"),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "job_id", "lease_token"],
            [
                "analysis_jobs.organization_id",
                "analysis_jobs.creator_membership_id",
                "analysis_jobs.id",
                "analysis_jobs.lease_token",
            ],
            name="fk_model_attempt_same_job_lease",
        ),
        CheckConstraint("number BETWEEN 1 AND 2", name="ck_model_attempt_number"),
        CheckConstraint(
            "requested_output_tokens BETWEEN 1 AND 4096", name="ck_model_attempt_output"
        ),
        CheckConstraint("provider IN ('openai', 'azure_openai')", name="ck_model_attempt_provider"),
        CheckConstraint(
            "model_reference ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'",
            name="ck_model_attempt_reference",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    job_id: Mapped[UUID] = mapped_column(Uuid)
    lease_token: Mapped[UUID] = mapped_column(Uuid)
    number: Mapped[int] = mapped_column(Integer)
    provider: Mapped[str] = mapped_column(String(16))
    model_reference: Mapped[str] = mapped_column(String(128))
    requested_output_tokens: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ModelAttemptObservation(Base):
    __tablename__ = "model_attempt_observations"
    __table_args__ = (
        UniqueConstraint("attempt_id", "slot", name="uq_model_observation_slot"),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "attempt_id"],
            [
                "model_attempts.organization_id",
                "model_attempts.creator_membership_id",
                "model_attempts.id",
            ],
            name="fk_model_observation_same_owner",
        ),
        CheckConstraint("slot BETWEEN 1 AND 2", name="ck_model_observation_slot"),
        CheckConstraint(
            "(input_tokens IS NULL) = (output_tokens IS NULL)",
            name="ck_model_observation_usage_pair",
        ),
        CheckConstraint(
            "input_tokens IS NULL OR input_tokens BETWEEN 0 AND 100000000",
            name="ck_model_observation_input",
        ),
        CheckConstraint(
            "output_tokens IS NULL OR output_tokens BETWEEN 0 AND 100000000",
            name="ck_model_observation_output",
        ),
        CheckConstraint(
            "(outcome = 'succeeded' AND failure_code IS NULL AND input_tokens IS NOT NULL) "
            "OR (outcome = 'failed' AND failure_code IS NOT NULL) "
            "OR (outcome = 'cancelled' AND failure_code IS NULL)",
            name="ck_model_observation_outcome",
        ),
        CheckConstraint(
            "outcome IN ('succeeded', 'failed', 'cancelled')",
            name="ck_model_observation_outcome_kind",
        ),
        CheckConstraint(
            "failure_code IS NULL OR failure_code IN ('disabled', 'closed', 'request_invalid', "
            "'transport', 'timeout', 'rate_limited', 'rejected', 'response_invalid', "
            "'output_invalid', 'refused', 'incomplete', 'response_limit')",
            name="ck_model_observation_failure",
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    attempt_id: Mapped[UUID] = mapped_column(Uuid)
    slot: Mapped[int] = mapped_column(Integer)
    outcome: Mapped[str] = mapped_column(String(16))
    failure_code: Mapped[str | None] = mapped_column(String(32))
    input_tokens: Mapped[int | None] = mapped_column(Integer)
    output_tokens: Mapped[int | None] = mapped_column(Integer)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
