from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class SourceProbeDriverObservation(Base):
    __tablename__ = "source_probe_driver_observations"
    __table_args__ = (
        CheckConstraint("kind = 'plain_explain'", name="ck_probe_driver_kind"),
        CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_probe_driver_statement"),
        CheckConstraint("sql_sha256 ~ '^[0-9a-f]{64}$'", name="ck_probe_driver_sql"),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_probe_driver_window",
        ),
    )
    id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("source_probe_estimate_records.id"), primary_key=True
    )
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    job_id: Mapped[UUID] = mapped_column(Uuid)
    lease_token: Mapped[UUID] = mapped_column(Uuid)
    plan_id: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    mapping_id: Mapped[UUID] = mapped_column(Uuid)
    credential_version_id: Mapped[UUID] = mapped_column(Uuid)
    catalog_version_id: Mapped[UUID] = mapped_column(Uuid)
    statement_index: Mapped[int] = mapped_column(Integer)
    sql_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(16))
