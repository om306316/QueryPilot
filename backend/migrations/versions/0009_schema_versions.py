"""Immutable bounded source schema versions and a monotonic tenant-owned head."""

import sqlalchemy as sa
from alembic import op

revision = "0009_schema_versions"
down_revision = "0008_source_grants"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "schema_versions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("credential_version_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("source_revision", sa.Integer(), nullable=False),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("organization_id", "source_id", "id", name="uq_schema_version_source"),
        sa.UniqueConstraint(
            "organization_id", "source_id", "revision", name="uq_schema_version_revision"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id"],
            ["data_sources.organization_id", "data_sources.id"],
            name="fk_schema_version_same_source",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "credential_version_id"],
            [
                "credential_versions.organization_id",
                "credential_versions.source_id",
                "credential_versions.id",
            ],
            name="fk_schema_version_same_credential",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_schema_version_same_creator",
        ),
        sa.CheckConstraint(
            "revision BETWEEN 1 AND 20 AND source_revision >= 1",
            name="ck_schema_version_revisions",
        ),
        sa.CheckConstraint(
            "octet_length(payload) BETWEEN 1 AND 1048576", name="ck_schema_version_bytes"
        ),
        sa.CheckConstraint(
            "content_sha256 = encode(sha256(payload), 'hex')", name="ck_schema_version_digest"
        ),
    )
    op.create_table(
        "source_catalog_heads",
        sa.Column("organization_id", sa.Uuid(), primary_key=True),
        sa.Column("source_id", sa.Uuid(), primary_key=True),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "version_id"],
            ["schema_versions.organization_id", "schema_versions.source_id", "schema_versions.id"],
            name="fk_catalog_head_same_version",
        ),
    )
    predicate = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
    )
    for table in ("schema_versions", "source_catalog_heads"):
        op.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY')
        op.execute(
            f'CREATE POLICY tenant_isolation ON "{table}" '
            f"USING ({predicate}) WITH CHECK ({predicate})"
        )
    op.execute(
        """
        CREATE FUNCTION public.querypilot_schema_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'schema history cannot be removed or mutated' USING ERRCODE = '42501';
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER schema_versions_immutable
        BEFORE UPDATE OR DELETE OR TRUNCATE ON schema_versions
        FOR EACH STATEMENT EXECUTE FUNCTION public.querypilot_schema_immutable()
        """
    )
    op.execute(
        """
        CREATE TRIGGER source_catalog_heads_retained
        BEFORE DELETE OR TRUNCATE ON source_catalog_heads
        FOR EACH STATEMENT EXECUTE FUNCTION public.querypilot_schema_immutable()
        """
    )
    op.execute(
        """
        CREATE FUNCTION public.querypilot_catalog_head_advance() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
            previous_revision integer := 0;
            next_revision integer;
        BEGIN
            IF TG_OP = 'UPDATE' THEN
                IF NEW.organization_id <> OLD.organization_id OR NEW.source_id <> OLD.source_id THEN
                    RAISE EXCEPTION 'catalog source cannot change' USING ERRCODE = '42501';
                END IF;
                SELECT revision INTO previous_revision FROM public.schema_versions
                WHERE organization_id = OLD.organization_id AND source_id = OLD.source_id
                  AND id = OLD.version_id;
            END IF;
            SELECT revision INTO next_revision FROM public.schema_versions
            WHERE organization_id = NEW.organization_id AND source_id = NEW.source_id
              AND id = NEW.version_id;
            IF previous_revision IS NULL OR next_revision IS NULL
               OR next_revision <> previous_revision + 1 THEN
                RAISE EXCEPTION 'catalog revision must advance by one' USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER source_catalog_heads_advance
        BEFORE INSERT OR UPDATE ON source_catalog_heads
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_catalog_head_advance()
        """
    )


def downgrade() -> None:
    op.drop_table("source_catalog_heads")
    op.execute("DROP FUNCTION public.querypilot_catalog_head_advance()")
    op.drop_table("schema_versions")
    op.execute("DROP FUNCTION public.querypilot_schema_immutable()")
