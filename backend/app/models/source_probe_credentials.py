from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKeyConstraint, Integer, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class SourceProbeCredentialResolution(Base):
    __tablename__ = "source_probe_credential_resolutions"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "id"],
            [
                "source_probe_issued_effects.organization_id",
                "source_probe_issued_effects.creator_membership_id",
                "source_probe_issued_effects.id",
            ],
            name="fk_probe_credential_effect_owner",
        ),
        ForeignKeyConstraint(
            ["organization_id", "source_id", "credential_version_id"],
            [
                "credential_versions.organization_id",
                "credential_versions.source_id",
                "credential_versions.id",
            ],
            name="fk_probe_credential_same_source",
        ),
        CheckConstraint("kind = 'plain_explain'", name="ck_probe_credential_kind"),
        CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_probe_credential_statement"),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_probe_credential_window",
        ),
    )
    id: Mapped[UUID] = mapped_column(Uuid, primary_key=True)
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    job_id: Mapped[UUID] = mapped_column(Uuid)
    lease_token: Mapped[UUID] = mapped_column(Uuid)
    plan_id: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    mapping_id: Mapped[UUID] = mapped_column(Uuid)
    credential_version_id: Mapped[UUID] = mapped_column(Uuid)
    statement_index: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(16))
