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


class SourceRowMapping(Base):
    __tablename__ = "source_row_mappings"
    __table_args__ = (
        UniqueConstraint("organization_id", "source_id", "id", name="uq_source_mapping_source"),
        UniqueConstraint(
            "source_id",
            "catalog_version_id",
            "schema_name",
            "table_name",
            name="uq_source_mapping_relation",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "catalog_version_id"],
            ["schema_versions.organization_id", "schema_versions.source_id", "schema_versions.id"],
            name="fk_source_mapping_catalog",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "credential_version_id"],
            [
                "credential_versions.organization_id",
                "credential_versions.source_id",
                "credential_versions.id",
            ],
            name="fk_source_mapping_credential",
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_source_mapping_creator",
        ),
        CheckConstraint(
            "user_revision >= 1 AND membership_revision >= 1", name="ck_source_mapping_actor"
        ),
        CheckConstraint("envelope_version = 1", name="ck_source_mapping_envelope"),
        CheckConstraint("octet_length(nonce) = 12", name="ck_source_mapping_nonce"),
        CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400", name="ck_source_mapping_ciphertext"
        ),
        CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_source_mapping_wrapped"
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    catalog_version_id: Mapped[UUID] = mapped_column(Uuid)
    credential_version_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    user_revision: Mapped[int] = mapped_column(Integer)
    membership_revision: Mapped[int] = mapped_column(Integer)
    schema_name: Mapped[str] = mapped_column(String(63))
    table_name: Mapped[str] = mapped_column(String(63))
    tenant_column: Mapped[str] = mapped_column(String(63))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    key_id: Mapped[str] = mapped_column(String(255))
    envelope_version: Mapped[int] = mapped_column(Integer)
    wrapped_key: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)


class SourceRowMappingRevocation(Base):
    __tablename__ = "source_row_mapping_revocations"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "source_id", "id"],
            [
                "source_row_mappings.organization_id",
                "source_row_mappings.source_id",
                "source_row_mappings.id",
            ],
            name="fk_source_mapping_revocation",
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_source_mapping_revocation_creator",
        ),
        CheckConstraint(
            "user_revision >= 1 AND membership_revision >= 1",
            name="ck_source_mapping_revocation_actor",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    user_revision: Mapped[int] = mapped_column(Integer)
    membership_revision: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
