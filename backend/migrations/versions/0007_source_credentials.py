"""Unverified source inventory and immutable encrypted credential versions."""

import sqlalchemy as sa
from alembic import op

revision = "0007_source_credentials"
down_revision = "0006_api_keys"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "data_sources",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("dialect", sa.String(16), nullable=False),
        sa.Column("host", sa.String(253), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("database_name", sa.String(63), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("current_credential_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.UniqueConstraint("organization_id", "id", name="uq_data_source_organization_id"),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_data_source_creator_same_organization",
        ),
        sa.CheckConstraint("dialect = 'postgresql'", name="ck_data_source_dialect"),
        sa.CheckConstraint("port BETWEEN 1 AND 65535", name="ck_data_source_port"),
        sa.CheckConstraint("revision >= 1", name="ck_data_source_revision"),
    )
    op.create_index(
        "ix_data_sources_organization_created",
        "data_sources",
        ["organization_id", "created_at", "id"],
    )
    op.create_table(
        "credential_versions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("key_id", sa.String(255), nullable=False),
        sa.Column("envelope_version", sa.Integer(), nullable=False),
        sa.Column("wrapped_key", sa.LargeBinary(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "organization_id", "source_id", "id", name="uq_credential_version_source"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id"],
            ["data_sources.organization_id", "data_sources.id"],
            name="fk_credential_version_same_source",
        ),
        sa.CheckConstraint("envelope_version = 1", name="ck_credential_envelope_version"),
        sa.CheckConstraint("octet_length(nonce) = 12", name="ck_credential_nonce"),
        sa.CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400", name="ck_credential_ciphertext"
        ),
        sa.CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_credential_wrapped_key"
        ),
    )
    op.create_index(
        "ix_credential_versions_source_created",
        "credential_versions",
        ["organization_id", "source_id", "created_at"],
    )
    op.create_foreign_key(
        "fk_data_source_current_credential",
        "data_sources",
        "credential_versions",
        ["organization_id", "id", "current_credential_id"],
        ["organization_id", "source_id", "id"],
        deferrable=True,
        initially="DEFERRED",
    )
    for table in ("data_sources", "credential_versions"):
        op.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY')
        predicate = (
            "organization_id = "
            "NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
        )
        op.execute(
            f'CREATE POLICY tenant_isolation ON "{table}" '
            f"USING ({predicate}) WITH CHECK ({predicate})"
        )
    op.execute(
        """
        CREATE FUNCTION public.querypilot_credential_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'credential_versions is immutable' USING ERRCODE = '42501';
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER credential_versions_immutable
        BEFORE UPDATE OR DELETE OR TRUNCATE ON credential_versions
        FOR EACH STATEMENT EXECUTE FUNCTION public.querypilot_credential_immutable()
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER credential_versions_immutable ON credential_versions")
    op.execute("DROP FUNCTION public.querypilot_credential_immutable()")
    op.drop_constraint("fk_data_source_current_credential", "data_sources", type_="foreignkey")
    op.drop_table("credential_versions")
    op.drop_table("data_sources")
