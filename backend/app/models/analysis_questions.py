from datetime import datetime
from uuid import UUID

from sqlalchemy import (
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

MAX_QUESTION_REQUESTS = 100


class AnalysisQuestion(Base):
    __tablename__ = "analysis_questions"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "creator_membership_id", "id", name="uq_question_owner_id"
        ),
        UniqueConstraint(
            "organization_id", "creator_membership_id", "slot", name="uq_question_owner_slot"
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_question_same_creator",
        ),
        CheckConstraint("slot BETWEEN 1 AND 100", name="ck_question_slot"),
        CheckConstraint("envelope_version = 1", name="ck_question_envelope_version"),
        CheckConstraint("octet_length(nonce) = 12", name="ck_question_nonce"),
        CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400", name="ck_question_ciphertext"
        ),
        CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_question_wrapped_key"
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    slot: Mapped[int] = mapped_column(Integer)
    key_id: Mapped[str] = mapped_column(String(255))
    envelope_version: Mapped[int] = mapped_column(Integer)
    wrapped_key: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
