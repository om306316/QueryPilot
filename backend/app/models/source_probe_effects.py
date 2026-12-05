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


class SourceProbeIssuedEffect(Base):
    __tablename__ = "source_probe_issued_effects"
    __table_args__ = (
        UniqueConstraint(
            "organization_id", "creator_membership_id", "id", name="uq_source_probe_owner"
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "id"],
            [
                "query_reservations.organization_id",
                "query_reservations.creator_membership_id",
                "query_reservations.id",
            ],
            name="fk_source_probe_reservation_owner",
        ),
        CheckConstraint("kind = 'plain_explain'", name="ck_source_probe_kind"),
        CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_source_probe_statement"),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_source_probe_window",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    job_id: Mapped[UUID] = mapped_column(Uuid)
    lease_token: Mapped[UUID] = mapped_column(Uuid)
    plan_id: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    mapping_id: Mapped[UUID] = mapped_column(Uuid)
    statement_index: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(16))
