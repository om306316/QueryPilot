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


class ModelCredential(Base):
    __tablename__ = "model_credentials"
    __table_args__ = (
        UniqueConstraint("organization_id", "slot", name="uq_model_credential_slot"),
        UniqueConstraint("organization_id", "id", name="uq_model_credential_tenant"),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_model_credential_creator",
        ),
        CheckConstraint("slot BETWEEN 1 AND 100", name="ck_model_credential_slot"),
        CheckConstraint("user_revision >= 1", name="ck_model_credential_user_revision"),
        CheckConstraint("membership_revision >= 1", name="ck_model_credential_member_revision"),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '7 days'",
            name="ck_model_credential_lifetime",
        ),
        CheckConstraint("envelope_version = 1", name="ck_model_credential_envelope"),
        CheckConstraint("octet_length(nonce) = 12", name="ck_model_credential_nonce"),
        CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400", name="ck_model_credential_ciphertext"
        ),
        CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_model_credential_wrapped_key"
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    slot: Mapped[int] = mapped_column(Integer)
    user_revision: Mapped[int] = mapped_column(Integer)
    membership_revision: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    key_id: Mapped[str] = mapped_column(String(255))
    envelope_version: Mapped[int] = mapped_column(Integer)
    wrapped_key: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)


class ModelKeyResolution(Base):
    __tablename__ = "model_key_resolutions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "id"],
            [
                "model_issued_effects.organization_id",
                "model_issued_effects.creator_membership_id",
                "model_issued_effects.id",
            ],
            name="fk_model_resolution_effect_owner",
        ),
        ForeignKeyConstraint(
            ["organization_id", "credential_id"],
            ["model_credentials.organization_id", "model_credentials.id"],
            name="fk_model_resolution_credential_tenant",
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "metric_consent_id"],
            [
                "metric_model_consents.organization_id",
                "metric_model_consents.creator_membership_id",
                "metric_model_consents.id",
            ],
            name="fk_model_resolution_metric_consent_owner",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    credential_id: Mapped[UUID] = mapped_column(Uuid)
    metric_consent_id: Mapped[UUID | None] = mapped_column(Uuid, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
