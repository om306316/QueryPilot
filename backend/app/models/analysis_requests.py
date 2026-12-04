from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Integer,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class AnalysisRequest(Base):
    __tablename__ = "analysis_requests"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "creator_membership_id", "id", name="uq_request_owner_id"
        ),
        UniqueConstraint("question_id", name="uq_request_question"),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "question_id"],
            [
                "analysis_questions.organization_id",
                "analysis_questions.creator_membership_id",
                "analysis_questions.id",
            ],
            name="fk_request_same_question_owner",
        ),
        CheckConstraint("user_revision >= 1", name="ck_request_user_revision"),
        CheckConstraint("membership_revision >= 1", name="ck_request_membership_revision"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    question_id: Mapped[UUID] = mapped_column(Uuid)
    user_revision: Mapped[int] = mapped_column(Integer)
    membership_revision: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
