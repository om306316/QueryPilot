from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class QueryReservation(Base):
    __tablename__ = "query_reservations"
    __table_args__ = (
        UniqueConstraint("plan_id", "statement_index", name="uq_query_reservation_statement"),
        UniqueConstraint(
            "organization_id", "creator_membership_id", "id", name="uq_query_reservation_owner"
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "job_id", "lease_token"],
            [
                "analysis_jobs.organization_id",
                "analysis_jobs.creator_membership_id",
                "analysis_jobs.id",
                "analysis_jobs.lease_token",
            ],
            name="fk_query_reservation_lease",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "mapping_id"],
            [
                "source_row_mappings.organization_id",
                "source_row_mappings.source_id",
                "source_row_mappings.id",
            ],
            name="fk_query_reservation_mapping",
        ),
        CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_query_reservation_statement"),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_query_reservation_window",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    job_id: Mapped[UUID] = mapped_column(Uuid)
    lease_token: Mapped[UUID] = mapped_column(Uuid)
    plan_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("metric_plan_records.id"))
    source_id: Mapped[UUID] = mapped_column(Uuid)
    mapping_id: Mapped[UUID] = mapped_column(Uuid)
    statement_index: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
