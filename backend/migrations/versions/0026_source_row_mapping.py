"""Immutable explicit operator source tenant mappings and revocations."""

import sqlalchemy as sa
from alembic import op

revision = "0026_source_row_mapping"
down_revision = "0025_metric_plan_records"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "source_row_mappings",
        sa.Column("id", sa.Uuid(), primary_key=True),
        *(
            sa.Column(name, sa.Uuid(), nullable=False)
            for name in (
                "organization_id",
                "source_id",
                "catalog_version_id",
                "credential_version_id",
                "creator_membership_id",
            )
        ),
        sa.Column("user_revision", sa.Integer(), nullable=False),
        sa.Column("membership_revision", sa.Integer(), nullable=False),
        sa.Column("schema_name", sa.String(63), nullable=False),
        sa.Column("table_name", sa.String(63), nullable=False),
        sa.Column("tenant_column", sa.String(63), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("key_id", sa.String(255), nullable=False),
        sa.Column("envelope_version", sa.Integer(), nullable=False),
        *(
            sa.Column(name, sa.LargeBinary(), nullable=False)
            for name in (
                "wrapped_key",
                "nonce",
                "ciphertext",
            )
        ),
        sa.UniqueConstraint("organization_id", "source_id", "id", name="uq_source_mapping_source"),
        sa.UniqueConstraint(
            "source_id",
            "catalog_version_id",
            "schema_name",
            "table_name",
            name="uq_source_mapping_relation",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "catalog_version_id"],
            ["schema_versions.organization_id", "schema_versions.source_id", "schema_versions.id"],
            name="fk_source_mapping_catalog",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "credential_version_id"],
            [
                "credential_versions.organization_id",
                "credential_versions.source_id",
                "credential_versions.id",
            ],
            name="fk_source_mapping_credential",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_source_mapping_creator",
        ),
        sa.CheckConstraint(
            "user_revision >= 1 AND membership_revision >= 1", name="ck_source_mapping_actor"
        ),
        sa.CheckConstraint("envelope_version = 1", name="ck_source_mapping_envelope"),
        sa.CheckConstraint("octet_length(nonce) = 12", name="ck_source_mapping_nonce"),
        sa.CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400", name="ck_source_mapping_ciphertext"
        ),
        sa.CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_source_mapping_wrapped"
        ),
    )
    op.create_table(
        "source_row_mapping_revocations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("user_revision", sa.Integer(), nullable=False),
        sa.Column("membership_revision", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "id"],
            [
                "source_row_mappings.organization_id",
                "source_row_mappings.source_id",
                "source_row_mappings.id",
            ],
            name="fk_source_mapping_revocation",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_source_mapping_revocation_creator",
        ),
        sa.CheckConstraint(
            "user_revision >= 1 AND membership_revision >= 1",
            name="ck_source_mapping_revocation_actor",
        ),
    )
    op.execute("""
        CREATE FUNCTION public.querypilot_source_mapping_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'source mappings are immutable' USING ERRCODE = '42501';
        END; $$
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_source_mapping_actor_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM public.memberships member
                JOIN public.users actor ON actor.id = member.user_id
                WHERE member.id = NEW.creator_membership_id
                  AND member.organization_id = NEW.organization_id
                  AND member.enabled AND member.role = 'ADMIN' AND actor.enabled
                  AND member.revision = NEW.membership_revision
                  AND actor.auth_revision = NEW.user_revision
            ) THEN
                RAISE EXCEPTION 'source mapping requires a current administrator'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_source_mapping_catalog_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM public.source_catalog_heads head
                JOIN public.schema_versions catalog ON catalog.id = head.version_id
                  AND catalog.organization_id = head.organization_id
                  AND catalog.source_id = head.source_id
                JOIN public.data_sources source ON source.id = head.source_id
                  AND source.organization_id = head.organization_id
                JOIN public.source_grants grant_row
                  ON grant_row.organization_id = head.organization_id
                  AND grant_row.source_id = head.source_id
                  AND grant_row.membership_id = NEW.creator_membership_id
                JOIN public.source_column_policies cp ON cp.organization_id = head.organization_id
                  AND cp.source_id = head.source_id AND cp.membership_id = grant_row.membership_id
                  AND cp.scope = grant_row.scope
                WHERE head.organization_id = NEW.organization_id AND head.source_id = NEW.source_id
                  AND catalog.id = NEW.catalog_version_id
                  AND catalog.credential_version_id = NEW.credential_version_id
                  AND source.revoked_at IS NULL AND source.revision = catalog.source_revision
                  AND source.current_credential_id = catalog.credential_version_id
                  AND grant_row.scope = 'catalog.read' AND grant_row.enabled
                  AND grant_row.membership_revision = NEW.membership_revision
                  AND grant_row.source_revision = source.revision
                  AND cp.enabled AND cp.eligibility_revision = grant_row.revision
                  AND cp.catalog_version_id = catalog.id
            ) THEN
                RAISE EXCEPTION 'source mapping requires current source catalog'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    for table in ("source_row_mappings", "source_row_mapping_revocations"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        predicate = (
            "organization_id = "
            "NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
        )
        op.execute(
            f"CREATE POLICY {table}_tenant ON {table} USING ({predicate}) WITH CHECK ({predicate})"
        )
        op.execute(
            f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE OR TRUNCATE "
            f"ON {table} FOR EACH STATEMENT "
            "EXECUTE FUNCTION public.querypilot_source_mapping_immutable()"
        )
        op.execute(
            f"CREATE TRIGGER {table}_actor_guard BEFORE INSERT ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION public.querypilot_source_mapping_actor_guard()"
        )
    op.execute("""
        CREATE TRIGGER source_mapping_catalog_guard BEFORE INSERT ON source_row_mappings
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_source_mapping_catalog_guard()
    """)


def downgrade() -> None:
    op.drop_table("source_row_mapping_revocations")
    op.drop_table("source_row_mappings")
    op.execute("DROP FUNCTION public.querypilot_source_mapping_catalog_guard()")
    op.execute("DROP FUNCTION public.querypilot_source_mapping_actor_guard()")
    op.execute("DROP FUNCTION public.querypilot_source_mapping_immutable()")
