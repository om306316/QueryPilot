"""Bounded immutable source-bound metric drafts and explicit approvals."""

import sqlalchemy as sa
from alembic import op

revision = "0021_semantic_metrics"
down_revision = "0020_source_targets"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "metric_versions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("catalog_version_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("user_revision", sa.Integer(), nullable=False),
        sa.Column("membership_revision", sa.Integer(), nullable=False),
        sa.Column("metric_key", sa.String(63), nullable=False),
        sa.Column("slot", sa.Integer(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("previous_revision", sa.Integer(), nullable=True),
        sa.Column("payload", sa.LargeBinary(), nullable=False),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("organization_id", "source_id", "id", name="uq_metric_version_source"),
        sa.UniqueConstraint(
            "organization_id",
            "source_id",
            "metric_key",
            "revision",
            name="uq_metric_version_revision",
        ),
        sa.UniqueConstraint(
            "organization_id", "source_id", "slot", "revision", name="uq_metric_version_slot"
        ),
        sa.UniqueConstraint(
            "organization_id",
            "source_id",
            "metric_key",
            "slot",
            "revision",
            name="uq_metric_version_predecessor",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "catalog_version_id"],
            ["schema_versions.organization_id", "schema_versions.source_id", "schema_versions.id"],
            name="fk_metric_version_catalog",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_metric_version_creator",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "metric_key", "slot", "previous_revision"],
            [
                "metric_versions.organization_id",
                "metric_versions.source_id",
                "metric_versions.metric_key",
                "metric_versions.slot",
                "metric_versions.revision",
            ],
            name="fk_metric_version_previous",
        ),
        sa.CheckConstraint(
            "slot BETWEEN 1 AND 32 AND revision BETWEEN 1 AND 20", name="ck_metric_version_bound"
        ),
        sa.CheckConstraint(
            "(revision = 1 AND previous_revision IS NULL) OR "
            "(revision > 1 AND previous_revision IS NOT NULL "
            "AND previous_revision = revision - 1)",
            name="ck_metric_version_previous",
        ),
        sa.CheckConstraint("metric_key ~ '^[a-z][a-z0-9_]{0,62}$'", name="ck_metric_version_key"),
        sa.CheckConstraint(
            "user_revision >= 1 AND membership_revision >= 1", name="ck_metric_version_actor"
        ),
        sa.CheckConstraint(
            "octet_length(payload) BETWEEN 1 AND 8192", name="ck_metric_version_bytes"
        ),
        sa.CheckConstraint(
            "content_sha256 = encode(sha256(payload), 'hex')", name="ck_metric_version_digest"
        ),
    )
    op.create_table(
        "metric_approvals",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("user_revision", sa.Integer(), nullable=False),
        sa.Column("membership_revision", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("version_id", name="uq_metric_approval_version"),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "version_id"],
            ["metric_versions.organization_id", "metric_versions.source_id", "metric_versions.id"],
            name="fk_metric_approval_version",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_metric_approval_creator",
        ),
        sa.CheckConstraint(
            "user_revision >= 1 AND membership_revision >= 1", name="ck_metric_approval_actor"
        ),
    )
    tenant = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
    )
    for table in ("metric_versions", "metric_approvals"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {table}_isolation ON {table} USING ({tenant}) WITH CHECK ({tenant})"
        )
        op.execute(
            f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION public.querypilot_schema_immutable()"
        )
    op.execute("""
        CREATE FUNCTION public.querypilot_metric_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
            catalog_id uuid;
            metric_name text;
            metric_revision integer;
        BEGIN
            IF NEW.created_at > clock_timestamp() OR NOT EXISTS (
                SELECT 1 FROM public.memberships m JOIN public.users u ON u.id = m.user_id
                WHERE m.organization_id = NEW.organization_id AND m.id = NEW.creator_membership_id
                  AND m.enabled AND u.enabled AND m.role = 'ADMIN'
                  AND m.revision = NEW.membership_revision AND u.auth_revision = NEW.user_revision
            ) THEN
                RAISE EXCEPTION 'metric publication requires current administrator'
                    USING ERRCODE = '42501';
            END IF;
            IF TG_TABLE_NAME = 'metric_versions' THEN
                catalog_id := NEW.catalog_version_id;
            ELSE
                SELECT catalog_version_id, metric_key, revision
                    INTO catalog_id, metric_name, metric_revision
                FROM public.metric_versions
                WHERE organization_id = NEW.organization_id AND source_id = NEW.source_id
                  AND id = NEW.version_id;
                IF metric_revision IS NULL OR EXISTS (
                    SELECT 1 FROM public.metric_versions WHERE organization_id = NEW.organization_id
                    AND source_id = NEW.source_id AND metric_key = metric_name
                    AND revision > metric_revision
                ) THEN
                    RAISE EXCEPTION 'approval requires latest exact metric version'
                        USING ERRCODE = '42501';
                END IF;
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM public.source_catalog_heads h
                JOIN public.schema_versions v ON v.organization_id = h.organization_id
                  AND v.source_id = h.source_id AND v.id = h.version_id
                JOIN public.data_sources s ON s.organization_id = v.organization_id
                  AND s.id = v.source_id
                WHERE h.organization_id = NEW.organization_id AND h.source_id = NEW.source_id
                  AND h.version_id = catalog_id AND s.revoked_at IS NULL
                  AND s.revision = v.source_revision
                  AND s.current_credential_id = v.credential_version_id
            ) THEN
                RAISE EXCEPTION 'metric requires current source catalog' USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    for table in ("metric_versions", "metric_approvals"):
        op.execute(
            f"CREATE TRIGGER {table}_guard BEFORE INSERT ON {table} "
            "FOR EACH ROW EXECUTE FUNCTION public.querypilot_metric_guard()"
        )


def downgrade() -> None:
    op.drop_table("metric_approvals")
    op.drop_table("metric_versions")
    op.execute("DROP FUNCTION public.querypilot_metric_guard()")
