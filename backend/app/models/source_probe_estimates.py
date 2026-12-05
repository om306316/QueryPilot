from datetime import datetime
from uuid import UUID

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKeyConstraint,
    Integer,
    LargeBinary,
    String,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from backend.app.models.system import Base


class SourceProbeEstimateRecord(Base):
    __tablename__ = "source_probe_estimate_records"
    __table_args__ = (
        ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "id"],
            [
                "source_probe_issued_effects.organization_id",
                "source_probe_issued_effects.creator_membership_id",
                "source_probe_issued_effects.id",
            ],
            name="fk_probe_estimate_effect_owner",
        ),
        ForeignKeyConstraint(
            ["id"],
            ["source_probe_credential_resolutions.id"],
            name="fk_probe_estimate_credential_resolution",
        ),
        CheckConstraint("kind = 'plain_explain'", name="ck_probe_estimate_kind"),
        CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_probe_estimate_statement"),
        CheckConstraint("sql_sha256 ~ '^[0-9a-f]{64}$'", name="ck_probe_estimate_sql"),
        CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_probe_estimate_dispatch_window",
        ),
        CheckConstraint(
            "retain_until > created_at AND retain_until <= created_at + interval '1 hour'",
            name="ck_probe_estimate_retention",
        ),
        CheckConstraint("envelope_version = 1", name="ck_probe_estimate_envelope"),
        CheckConstraint("octet_length(nonce) = 12", name="ck_probe_estimate_nonce"),
        CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400", name="ck_probe_estimate_ciphertext"
        ),
        CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_probe_estimate_wrapped_key"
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
    catalog_version_id: Mapped[UUID] = mapped_column(Uuid)
    statement_index: Mapped[int] = mapped_column(Integer)
    sql_sha256: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    retain_until: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    kind: Mapped[str] = mapped_column(String(16))
    key_id: Mapped[str] = mapped_column(String(255))
    envelope_version: Mapped[int] = mapped_column(Integer)
    wrapped_key: Mapped[bytes] = mapped_column(LargeBinary)
    nonce: Mapped[bytes] = mapped_column(LargeBinary)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary)
