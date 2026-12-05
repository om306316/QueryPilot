from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class SourceSelectCredentialResolution(Base):
    __tablename__ = "source_select_credential_resolutions"
    __table_args__ = (
        CheckConstraint("kind = 'select'", name="ck_select_credential_kind"),
        CheckConstraint(
            "mode IN ('within_estimate','explicit_review')", name="ck_select_credential_mode"
        ),
        CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_select_credential_statement"),
        CheckConstraint("row_limit BETWEEN 1 AND 1000", name="ck_select_credential_rows"),
        CheckConstraint("sql_sha256 ~ '^[0-9a-f]{64}$'", name="ck_select_credential_sql"),
        CheckConstraint("explain_sha256 ~ '^[0-9a-f]{64}$'", name="ck_select_credential_explain"),
        CheckConstraint("envelope_sha256 ~ '^[0-9a-f]{64}$'", name="ck_select_credential_envelope"),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_select_credential_window",
        ),
    )
    id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("source_select_issued_effects.id"), primary_key=True
    )
    organization_id: Mapped[UUID] = mapped_column(Uuid)
    creator_membership_id: Mapped[UUID] = mapped_column(Uuid)
    job_id: Mapped[UUID] = mapped_column(Uuid)
    lease_token: Mapped[UUID] = mapped_column(Uuid)
    plan_id: Mapped[UUID] = mapped_column(Uuid)
    source_id: Mapped[UUID] = mapped_column(Uuid)
    mapping_id: Mapped[UUID] = mapped_column(Uuid)
    credential_version_id: Mapped[UUID] = mapped_column(Uuid)
    catalog_version_id: Mapped[UUID] = mapped_column(Uuid)
    statement_index: Mapped[int] = mapped_column(Integer)
    row_limit: Mapped[int] = mapped_column(Integer)
    sql_sha256: Mapped[str] = mapped_column(String(64))
    explain_sha256: Mapped[str] = mapped_column(String(64))
    envelope_sha256: Mapped[str] = mapped_column(String(64))
    mode: Mapped[str] = mapped_column(String(24))
    kind: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
