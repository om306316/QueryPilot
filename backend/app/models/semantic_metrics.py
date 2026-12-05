from datetime import datetime
from uuid import UUID, uuid4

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

from backend.app.models.system import Base, utcnow


class MetricVersion(Base):
    __tablename__ = "metric_versions"
    __table_args__ = (
        UniqueConstraint("organization_id", "source_id", "id", name="uq_metric_version_source"),
        UniqueConstraint(
            "organization_id",
            "source_id",
            "metric_key",
            "revision",
            name="uq_metric_version_revision",
        ),
        UniqueConstraint(
            "organization_id", "source_id", "slot", "revision", name="uq_metric_version_slot"
        ),
        UniqueConstraint(
            "organization_id",
            "source_id",
            "metric_key",
            "slot",
            "revision",
            name="uq_metric_version_predecessor",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "catalog_version_id"],
            ["schema_versions.organization_id", "schema_versions.source_id", "schema_versions.id"],
            name="fk_metric_version_catalog",
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_metric_version_creator",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "metric_key", "slot", "previous_revision"],
            [
                "metric_versions.organization_id",
                "metric_versions.source_id",
                "metric_versions.metric_key",
                "metric_versions.slot",
                "metric_versions.revision",
            ],
            name="fk_metric_version_previous",
        ),
        CheckConstraint(
            "slot BETWEEN 1 AND 32 AND revision BETWEEN 1 AND 20", name="ck_metric_version_bound"
        ),
        CheckConstraint(
            "(revision = 1 AND previous_revision IS NULL) OR "
            "(revision > 1 AND previous_revision IS NOT NULL "
            "AND previous_revision = revision - 1)",
            name="ck_metric_version_previous",
        ),
        CheckConstraint("metric_key ~ '^[a-z][a-z0-9_]{0,62}$'", name="ck_metric_version_key"),
        CheckConstraint(
            "user_revision >= 1 AND membership_revision >= 1", name="ck_metric_version_actor"
        ),
        CheckConstraint("octet_length(payload) BETWEEN 1 AND 8192", name="ck_metric_version_bytes"),
        CheckConstraint(
            "content_sha256 = encode(sha256(payload), 'hex')", name="ck_metric_version_digest"
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    catalog_version_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    user_revision: Mapped[int] = mapped_column(Integer)
    membership_revision: Mapped[int] = mapped_column(Integer)
    metric_key: Mapped[str] = mapped_column(String(63))
    slot: Mapped[int] = mapped_column(Integer)
    revision: Mapped[int] = mapped_column(Integer)
    previous_revision: Mapped[int | None] = mapped_column(Integer)
    payload: Mapped[bytes] = mapped_column(LargeBinary)
    content_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class MetricApproval(Base):
    __tablename__ = "metric_approvals"
    __table_args__ = (
        UniqueConstraint("version_id", name="uq_metric_approval_version"),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "version_id"],
            ["metric_versions.organization_id", "metric_versions.source_id", "metric_versions.id"],
            name="fk_metric_approval_version",
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_metric_approval_creator",
        ),
        CheckConstraint(
            "user_revision >= 1 AND membership_revision >= 1", name="ck_metric_approval_actor"
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    version_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    user_revision: Mapped[int] = mapped_column(Integer)
    membership_revision: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
