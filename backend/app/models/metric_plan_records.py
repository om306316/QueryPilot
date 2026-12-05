from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    LargeBinary,
    String,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class MetricPlanRecord(Base):
    __tablename__ = "metric_plan_records"
    __table_args__ = (
        UniqueConstraint("job_id", name="uq_metric_plan_job"),
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "job_id", "lease_token"],
            [
                "analysis_jobs.organization_id",
                "analysis_jobs.creator_membership_id",
                "analysis_jobs.id",
                "analysis_jobs.lease_token",
            ],
            name="fk_metric_plan_job_lease",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "metric_version_id"],
            ["metric_versions.organization_id", "metric_versions.source_id", "metric_versions.id"],
            name="fk_metric_plan_version",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "catalog_version_id"],
            ["schema_versions.organization_id", "schema_versions.source_id", "schema_versions.id"],
            name="fk_metric_plan_catalog",
        ),
        CheckConstraint(
            "user_revision >= 1 AND membership_revision >= 1 "
            "AND source_grant_revision >= 1 AND column_policy_revision >= 1",
            name="ck_metric_plan_revisions",
        ),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '30 seconds'",
            name="ck_metric_plan_window",
        ),
        CheckConstraint("envelope_version = 1", name="ck_metric_plan_envelope"),
        CheckConstraint("octet_length(nonce) = 12", name="ck_metric_plan_nonce"),
        CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400", name="ck_metric_plan_ciphertext"
        ),
        CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_metric_plan_wrapped_key"
        ),
    )

    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    job_id: Mapped[UUID] = mapped_column(Uuid)
    lease_token: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    metric_version_id: Mapped[UUID] = mapped_column(Uuid)
    catalog_version_id: Mapped[UUID] = mapped_column(Uuid)
    approval_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("metric_approvals.id"))
    credential_version_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("credential_versions.id"))
    source_grant_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("source_grants.id"))
    column_policy_id: Mapped[UUID] = mapped_column(Uuid, ForeignKey("source_column_policies.id"))
    user_revision: Mapped[int] = mapped_column(Integer)
    membership_revision: Mapped[int] = mapped_column(Integer)
    source_grant_revision: Mapped[int] = mapped_column(Integer)
    column_policy_revision: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    key_id: Mapped[str] = mapped_column(String(255))
    envelope_version: Mapped[int] = mapped_column(Integer)
    wrapped_key: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
