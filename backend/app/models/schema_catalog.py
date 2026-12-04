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

MAX_CATALOG_VERSIONS = 20


class SchemaVersion(Base):
    __tablename__ = "schema_versions"
    __table_args__ = (
        UniqueConstraint("organization_id", "source_id", "id", name="uq_schema_version_source"),
        UniqueConstraint(
            "organization_id", "source_id", "revision", name="uq_schema_version_revision"
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id"],
            ["data_sources.organization_id", "data_sources.id"],
            name="fk_schema_version_same_source",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "credential_version_id"],
            [
                "credential_versions.organization_id",
                "credential_versions.source_id",
                "credential_versions.id",
            ],
            name="fk_schema_version_same_credential",
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_schema_version_same_creator",
        ),
        CheckConstraint(
            f"revision BETWEEN 1 AND {MAX_CATALOG_VERSIONS} AND source_revision >= 1",
            name="ck_schema_version_revisions",
        ),
        CheckConstraint(
            "octet_length(payload) BETWEEN 1 AND 1048576", name="ck_schema_version_bytes"
        ),
        CheckConstraint(
            "content_sha256 = encode(sha256(payload), 'hex')", name="ck_schema_version_digest"
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    credential_version_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    revision: Mapped[int] = mapped_column(Integer)
    source_revision: Mapped[int] = mapped_column(Integer)
    payload: Mapped[bytes] = mapped_column(LargeBinary)
    content_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)


class SourceCatalogHead(Base):
    __tablename__ = "source_catalog_heads"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "source_id", "version_id"],
            ["schema_versions.organization_id", "schema_versions.source_id", "schema_versions.id"],
            name="fk_catalog_head_same_version",
        ),
    )

    organization_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    source_id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    version_id: Mapped[UUID] = mapped_column(Uuid)
