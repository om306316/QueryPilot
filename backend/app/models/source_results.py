from datetime import datetime
from uuid import UUID

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, LargeBinary, String, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class SourceResultRecord(Base):
    __tablename__ = "source_result_records"
    __table_args__ = (
        CheckConstraint("kind = 'select'", name="ck_source_result_kind"),
        CheckConstraint(
            "mode IN ('within_estimate','explicit_review')", name="ck_source_result_mode"
        ),
        CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_source_result_statement"),
        CheckConstraint("row_limit BETWEEN 1 AND 1000", name="ck_source_result_rows"),
        CheckConstraint("row_count BETWEEN 0 AND row_limit", name="ck_source_result_count"),
        CheckConstraint("column_count BETWEEN 1 AND 32", name="ck_source_result_columns"),
        *(
            CheckConstraint(f"{name} ~ '^[0-9a-f]{{64}}$'", name=f"ck_source_result_{suffix}")
            for name, suffix in (
                ("sql_sha256", "sql"),
                ("explain_sha256", "explain"),
                ("envelope_sha256", "cost_envelope"),
                ("result_explain_sha256", "fresh_explain"),
            )
        ),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_source_result_dispatch",
        ),
        CheckConstraint(
            "retain_until > created_at AND retain_until <= created_at + interval '1 hour'",
            name="ck_source_result_retention",
        ),
        CheckConstraint("envelope_version = 1", name="ck_source_result_envelope"),
        CheckConstraint("octet_length(nonce) = 12", name="ck_source_result_nonce"),
        CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 131088", name="ck_source_result_ciphertext"
        ),
        CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_source_result_wrapped_key"
        ),
    )
    id: Mapped[UUID] = mapped_column(
        Uuid, ForeignKey("source_select_credential_resolutions.id"), primary_key=True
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
    row_count: Mapped[int] = mapped_column(Integer)
    column_count: Mapped[int] = mapped_column(Integer)
    sql_sha256: Mapped[str] = mapped_column(String(64))
    explain_sha256: Mapped[str] = mapped_column(String(64))
    envelope_sha256: Mapped[str] = mapped_column(String(64))
    result_explain_sha256: Mapped[str] = mapped_column(String(64))
    mode: Mapped[str] = mapped_column(String(24))
    kind: Mapped[str] = mapped_column(String(16))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    retain_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    key_id: Mapped[str] = mapped_column(String(255))
    envelope_version: Mapped[int] = mapped_column(Integer)
    wrapped_key: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
