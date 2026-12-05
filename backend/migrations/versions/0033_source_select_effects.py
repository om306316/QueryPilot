"""Immutable bounded SELECT intent, not source execution."""

import sqlalchemy as sa
from alembic import op

revision = "0033_source_select_effects"
down_revision = "0032_source_cost_authorizations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    table = "source_select_issued_effects"
    op.create_table(
        table,
        sa.Column(
            "id", sa.Uuid(), sa.ForeignKey("source_cost_authorizations.id"), primary_key=True
        ),
        *(
            sa.Column(name, sa.Uuid(), nullable=False)
            for name in (
                "organization_id",
                "creator_membership_id",
                "job_id",
                "lease_token",
                "plan_id",
                "source_id",
                "mapping_id",
                "credential_version_id",
                "catalog_version_id",
            )
        ),
        sa.Column("statement_index", sa.Integer(), nullable=False),
        sa.Column("row_limit", sa.Integer(), nullable=False),
        *(
            sa.Column(name, sa.String(64), nullable=False)
            for name in (
                "sql_sha256",
                "explain_sha256",
                "envelope_sha256",
            )
        ),
        sa.Column("mode", sa.String(24), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("kind = 'select'", name="ck_source_select_kind"),
        sa.CheckConstraint(
            "mode IN ('within_estimate','explicit_review')", name="ck_source_select_mode"
        ),
        sa.CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_source_select_statement"),
        sa.CheckConstraint("row_limit BETWEEN 1 AND 1000", name="ck_source_select_rows"),
        sa.CheckConstraint("sql_sha256 ~ '^[0-9a-f]{64}$'", name="ck_source_select_sql"),
        sa.CheckConstraint("explain_sha256 ~ '^[0-9a-f]{64}$'", name="ck_source_select_explain"),
        sa.CheckConstraint("envelope_sha256 ~ '^[0-9a-f]{64}$'", name="ck_source_select_envelope"),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_source_select_window",
        ),
    )
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    predicate = """
        organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid
        AND creator_membership_id =
            NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid
    """
    op.execute(
        f"CREATE POLICY source_select_owner ON {table} USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute(f"""
        CREATE TRIGGER source_select_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON {table} FOR EACH STATEMENT
        EXECUTE FUNCTION public.querypilot_source_mapping_immutable()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_source_select_cost_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM public.source_cost_authorizations cost
                WHERE cost.id=NEW.id AND cost.organization_id=NEW.organization_id
                  AND cost.creator_membership_id=NEW.creator_membership_id
                  AND cost.job_id=NEW.job_id AND cost.lease_token=NEW.lease_token
                  AND cost.plan_id=NEW.plan_id AND cost.source_id=NEW.source_id
                  AND cost.mapping_id=NEW.mapping_id
                  AND cost.catalog_version_id=NEW.catalog_version_id
                  AND cost.credential_version_id=NEW.credential_version_id
                  AND cost.statement_index=NEW.statement_index
                  AND cost.sql_sha256=NEW.sql_sha256 AND cost.explain_sha256=NEW.explain_sha256
                  AND cost.envelope_sha256=NEW.envelope_sha256 AND cost.mode=NEW.mode
                  AND cost.expires_at>clock_timestamp()
                  AND NEW.created_at>=cost.created_at AND NEW.expires_at<=cost.expires_at
            ) THEN
                RAISE EXCEPTION 'SELECT issuance requires exact current cost authorization'
                    USING ERRCODE='42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    for name, function in (
        ("cost", "querypilot_source_select_cost_guard"),
        ("estimate", "querypilot_source_cost_guard"),
        ("source", "querypilot_query_reservation_guard"),
    ):
        op.execute(
            f"CREATE TRIGGER source_select_{name}_guard BEFORE INSERT ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION public.{function}()"
        )


def downgrade() -> None:
    op.drop_table("source_select_issued_effects")
    op.execute("DROP FUNCTION public.querypilot_source_select_cost_guard()")
