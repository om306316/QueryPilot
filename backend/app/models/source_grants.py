from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base, utcnow


class SourceGrant(Base):
    __tablename__ = "source_grants"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "source_id",
            "membership_id",
            "scope",
            name="uq_source_grant_subject_scope",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id"],
            ["data_sources.organization_id", "data_sources.id"],
            name="fk_source_grant_same_source",
        ),
        ForeignKeyConstraint(
            ["organization_id", "membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_source_grant_same_member",
        ),
        CheckConstraint("scope IN ('catalog.read', 'query.execute')", name="ck_source_grant_scope"),
        CheckConstraint(
            "revision >= 1 AND membership_revision >= 1 AND source_revision >= 1",
            name="ck_source_grant_revisions",
        ),
        Index("ix_source_grants_source", "organization_id", "source_id", "id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    membership_id: Mapped[UUID] = mapped_column(Uuid)
    scope: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(Boolean)
    revision: Mapped[int] = mapped_column(Integer)
    membership_revision: Mapped[int] = mapped_column(Integer)
    source_revision: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
