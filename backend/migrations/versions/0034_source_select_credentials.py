"""Immutable one-time SELECT credential release, not analytical execution."""

import sqlalchemy as sa
from alembic import op

revision = "0034_source_select_credentials"
down_revision = "0033_source_select_effects"
branch_labels = None
depends_on = None


def upgrade() -> None:
    table = "source_select_credential_resolutions"
    bindings = (
        "organization_id",
        "creator_membership_id",
        "job_id",
        "lease_token",
        "plan_id",
        "source_id",
        "mapping_id",
        "credential_version_id",
        "catalog_version_id",
        "statement_index",
        "row_limit",
        "sql_sha256",
        "explain_sha256",
        "envelope_sha256",
        "mode",
        "kind",
    )
    op.create_table(
        table,
        sa.Column(
            "id", sa.Uuid(), sa.ForeignKey("source_select_issued_effects.id"), primary_key=True
        ),
        *(sa.Column(name, sa.Uuid(), nullable=False) for name in bindings[:9]),
        sa.Column("statement_index", sa.Integer(), nullable=False),
        sa.Column("row_limit", sa.Integer(), nullable=False),
        *(sa.Column(name, sa.String(64), nullable=False) for name in bindings[11:14]),
        sa.Column("mode", sa.String(24), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint("kind = 'select'", name="ck_select_credential_kind"),
        sa.CheckConstraint(
            "mode IN ('within_estimate','explicit_review')", name="ck_select_credential_mode"
        ),
        sa.CheckConstraint(
            "statement_index BETWEEN 0 AND 5", name="ck_select_credential_statement"
        ),
        sa.CheckConstraint("row_limit BETWEEN 1 AND 1000", name="ck_select_credential_rows"),
        sa.CheckConstraint("sql_sha256 ~ '^[0-9a-f]{64}$'", name="ck_select_credential_sql"),
        sa.CheckConstraint(
            "explain_sha256 ~ '^[0-9a-f]{64}$'", name="ck_select_credential_explain"
        ),
        sa.CheckConstraint(
            "envelope_sha256 ~ '^[0-9a-f]{64}$'", name="ck_select_credential_envelope"
        ),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_select_credential_window",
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
        f"CREATE POLICY select_credential_owner ON {table} "
        f"USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute(f"""
        CREATE TRIGGER select_credential_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON {table} FOR EACH STATEMENT
        EXECUTE FUNCTION public.querypilot_source_mapping_immutable()
    """)
    exact = " AND ".join(f"issued.{name}=NEW.{name}" for name in bindings)
    op.execute(f"""
        CREATE FUNCTION public.querypilot_select_credential_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM public.source_select_issued_effects issued
                WHERE issued.id=NEW.id AND {exact}
                  AND issued.kind='select' AND issued.expires_at>clock_timestamp()
                  AND NEW.created_at>=issued.created_at AND NEW.expires_at<=issued.expires_at
            ) THEN
                RAISE EXCEPTION 'credential resolution requires current exact issued SELECT'
                    USING ERRCODE='42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    for name, function in (
        ("effect", "querypilot_select_credential_guard"),
        ("cost", "querypilot_source_select_cost_guard"),
        ("estimate", "querypilot_source_cost_guard"),
        ("source", "querypilot_query_reservation_guard"),
    ):
        op.execute(
            f"CREATE TRIGGER select_credential_{name}_guard BEFORE INSERT ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION public.{function}()"
        )


def downgrade() -> None:
    op.drop_table("source_select_credential_resolutions")
    op.execute("DROP FUNCTION public.querypilot_select_credential_guard()")
