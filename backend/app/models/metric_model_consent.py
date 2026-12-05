from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Integer,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class MetricModelConsent(Base):
    __tablename__ = "metric_model_consents"
    __table_args__ = (
        UniqueConstraint("request_id", name="uq_metric_model_consent_request"),
        UniqueConstraint(
            "organization_id",
            "creator_membership_id",
            "id",
            name="uq_metric_model_consent_owner",
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "request_id"],
            [
                "analysis_requests.organization_id",
                "analysis_requests.creator_membership_id",
                "analysis_requests.id",
            ],
            name="fk_metric_model_request",
        ),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "question_consent_id"],
            [
                "model_question_consents.organization_id",
                "model_question_consents.creator_membership_id",
                "model_question_consents.id",
            ],
            name="fk_metric_model_question_consent",
        ),
        ForeignKeyConstraint(
            ["organization_id", "profile_id"],
            ["model_profiles.organization_id", "model_profiles.id"],
            name="fk_metric_model_profile",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "metric_version_id"],
            ["metric_versions.organization_id", "metric_versions.source_id", "metric_versions.id"],
            name="fk_metric_model_version",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "catalog_version_id"],
            ["schema_versions.organization_id", "schema_versions.source_id", "schema_versions.id"],
            name="fk_metric_model_catalog",
        ),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '300 seconds'",
            name="ck_metric_model_lifetime",
        ),
        CheckConstraint(
            "source_grant_revision >= 1 AND column_policy_revision >= 1",
            name="ck_metric_model_revisions",
        ),
        CheckConstraint("metric_key ~ '^[a-z][a-z0-9_]{0,62}$'", name="ck_metric_model_key"),
        CheckConstraint("content_sha256 ~ '^[0-9a-f]{64}$'", name="ck_metric_model_digest"),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    request_id: Mapped[UUID] = mapped_column(Uuid)
    question_consent_id: Mapped[UUID] = mapped_column(Uuid)
    profile_id: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    catalog_version_id: Mapped[UUID] = mapped_column(Uuid)
    metric_version_id: Mapped[UUID] = mapped_column(Uuid)
    metric_key: Mapped[str] = mapped_column(String(63))
    content_sha256: Mapped[str] = mapped_column(String(64))
    source_grant_id: Mapped[UUID] = mapped_column(Uuid)
    source_grant_revision: Mapped[int] = mapped_column(Integer)
    column_policy_id: Mapped[UUID] = mapped_column(Uuid)
    column_policy_revision: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
