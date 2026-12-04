from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import (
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


class DataSource(Base):
    __tablename__ = "data_sources"
    __table_args__ = (
        UniqueConstraint("organization_id", "id", name="uq_data_source_organization_id"),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_data_source_creator_same_organization",
        ),
        ForeignKeyConstraint(
            ["organization_id", "id", "current_credential_id"],
            [
                "credential_versions.organization_id",
                "credential_versions.source_id",
                "credential_versions.id",
            ],
            name="fk_data_source_current_credential",
            use_alter=True,
            deferrable=True,
            initially="DEFERRED",
        ),
        CheckConstraint("dialect = 'postgresql'", name="ck_data_source_dialect"),
        CheckConstraint("port BETWEEN 1 AND 65535", name="ck_data_source_port"),
        CheckConstraint("revision >= 1", name="ck_data_source_revision"),
        Index("ix_data_sources_organization_created", "organization_id", "created_at", "id"),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    name: Mapped[str] = mapped_column(String(80))
    dialect: Mapped[str] = mapped_column(String(16))
    host: Mapped[str] = mapped_column(String(253))
    port: Mapped[int] = mapped_column(Integer)
    database_name: Mapped[str] = mapped_column(String(63))
    revision: Mapped[int] = mapped_column(Integer, default=1)
    current_credential_id: Mapped[UUID] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class CredentialVersion(Base):
    __tablename__ = "credential_versions"
    __table_args__ = (
        UniqueConstraint("organization_id", "source_id", "id", name="uq_credential_version_source"),
        ForeignKeyConstraint(
            ["organization_id", "source_id"],
            ["data_sources.organization_id", "data_sources.id"],
            name="fk_credential_version_same_source",
        ),
        CheckConstraint("envelope_version = 1", name="ck_credential_envelope_version"),
        CheckConstraint("octet_length(nonce) = 12", name="ck_credential_nonce"),
        CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400", name="ck_credential_ciphertext"
        ),
        CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_credential_wrapped_key"
        ),
        Index(
            "ix_credential_versions_source_created", "organization_id", "source_id", "created_at"
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True, default=uuid4)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    key_id: Mapped[str] = mapped_column(String(255))
    envelope_version: Mapped[int] = mapped_column(Integer)
    wrapped_key: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=utcnow)
