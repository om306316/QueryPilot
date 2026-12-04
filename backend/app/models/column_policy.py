from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base, utcnow


class SourceColumnPolicy(Base):
    __tablename__ = "source_column_policies"
    __table_args__ = (
        UniqueConstraint(
            "organization_id",
            "source_id",
            "membership_id",
            "scope",
            name="uq_column_policy_subject_scope",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "membership_id", "scope"],
            [
                "source_grants.organization_id",
                "source_grants.source_id",
                "source_grants.membership_id",
                "source_grants.scope",
            ],
            name="fk_column_policy_same_eligibility",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "catalog_version_id"],
            ["schema_versions.organization_id", "schema_versions.source_id", "schema_versions.id"],
            name="fk_column_policy_same_catalog",
        ),
        CheckConstraint(
            "scope IN ('catalog.read', 'query.execute')", name="ck_column_policy_scope"
        ),
        CheckConstraint(
            "revision >= 1 AND eligibility_revision >= 1", name="ck_column_policy_revisions"
        ),
        CheckConstraint(
            "octet_length(policy_payload) BETWEEN 1 AND 262144", name="ck_column_policy_bytes"
        ),
        Index("ix_column_policies_source", "organization_id", "source_id", "id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    membership_id: Mapped[UUID] = mapped_column(Uuid)
    scope: Mapped[str] = mapped_column(String(16))
    enabled: Mapped[bool] = mapped_column(Boolean)
    revision: Mapped[int] = mapped_column(Integer)
    eligibility_revision: Mapped[int] = mapped_column(Integer)
    catalog_version_id: Mapped[UUID] = mapped_column(Uuid)
    policy_payload: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
