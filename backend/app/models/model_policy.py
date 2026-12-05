from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Integer,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class ModelProfile(Base):
    __tablename__ = "model_profiles"
    __table_args__ = (
        UniqueConstraint("organization_id", "id", name="uq_model_profile_tenant"),
        UniqueConstraint("organization_id", "slot", name="uq_model_profile_slot"),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_model_profile_creator",
        ),
        CheckConstraint("slot BETWEEN 1 AND 100", name="ck_model_profile_slot"),
        CheckConstraint("user_revision >= 1", name="ck_model_profile_user_revision"),
        CheckConstraint("membership_revision >= 1", name="ck_model_profile_member_revision"),
        CheckConstraint("jsonb_typeof(configuration) = 'object'", name="ck_model_profile_config"),
        CheckConstraint(
            "octet_length(configuration::text) BETWEEN 1 AND 2048",
            name="ck_model_profile_config_bytes",
        ),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '7 days'",
            name="ck_model_profile_lifetime",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    slot: Mapped[int] = mapped_column(Integer)
    user_revision: Mapped[int] = mapped_column(Integer)
    membership_revision: Mapped[int] = mapped_column(Integer)
    configuration: Mapped[dict[str, object]] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ModelProfileRevocation(Base):
    __tablename__ = "model_profile_revocations"
    __table_args__ = (
        UniqueConstraint("profile_id", name="uq_model_profile_revocation"),
        ForeignKeyConstraint(
            ["organization_id", "profile_id"],
            ["model_profiles.organization_id", "model_profiles.id"],
            name="fk_model_revocation_same_tenant",
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_model_revocation_creator",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    profile_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class ModelQuestionConsent(Base):
    __tablename__ = "model_question_consents"
    __table_args__ = (
        UniqueConstraint("request_id", name="uq_model_consent_request"),
        UniqueConstraint(
            "organization_id", "creator_membership_id", "id", name="uq_model_consent_owner"
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "request_id"],
            [
                "analysis_requests.organization_id",
                "analysis_requests.creator_membership_id",
                "analysis_requests.id",
            ],
            name="fk_model_consent_request_owner",
        ),
        ForeignKeyConstraint(
            ["organization_id", "profile_id"],
            ["model_profiles.organization_id", "model_profiles.id"],
            name="fk_model_consent_profile_tenant",
        ),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '300 seconds'",
            name="ck_model_consent_lifetime",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    request_id: Mapped[UUID] = mapped_column(Uuid)
    profile_id: Mapped[UUID] = mapped_column(Uuid)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
