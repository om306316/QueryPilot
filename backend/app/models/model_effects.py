from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class ModelIssuedEffect(Base):
    __tablename__ = "model_issued_effects"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "creator_membership_id", "id", name="uq_model_effect_owner"
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "id"],
            [
                "model_attempts.organization_id",
                "model_attempts.creator_membership_id",
                "model_attempts.id",
            ],
            name="fk_model_effect_attempt_owner",
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "consent_id"],
            [
                "model_question_consents.organization_id",
                "model_question_consents.creator_membership_id",
                "model_question_consents.id",
            ],
            name="fk_model_effect_consent_owner",
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "metric_consent_id"],
            [
                "metric_model_consents.organization_id",
                "metric_model_consents.creator_membership_id",
                "metric_model_consents.id",
            ],
            name="fk_model_effect_metric_consent_owner",
        ),
        CheckConstraint(
            "dispatch_deadline_at > created_at "
            "AND dispatch_deadline_at <= created_at + interval '60 seconds'",
            name="ck_model_effect_window",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    consent_id: Mapped[UUID] = mapped_column(Uuid)
    metric_consent_id: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    dispatch_deadline_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
