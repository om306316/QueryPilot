"""Immutable protected result staging, not trusted SELECT observation."""

import sqlalchemy as sa
from alembic import op

revision = "0035_source_results"
down_revision = "0034_source_select_credentials"
branch_labels = None
depends_on = None


def upgrade() -> None:
    table = "source_result_records"
    identifiers = (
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
    digests = ("sql_sha256", "explain_sha256", "envelope_sha256", "result_explain_sha256")
    op.create_table(
        table,
        sa.Column(
            "id",
            sa.Uuid(),
            sa.ForeignKey("source_select_credential_resolutions.id"),
            primary_key=True,
        ),
        *(sa.Column(name, sa.Uuid(), nullable=False) for name in identifiers),
        *(
            sa.Column(name, sa.Integer(), nullable=False)
            for name in ("statement_index", "row_limit", "row_count", "column_count")
        ),
        *(sa.Column(name, sa.String(64), nullable=False) for name in digests),
        sa.Column("mode", sa.String(24), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        *(
            sa.Column(name, sa.DateTime(timezone=True), nullable=False)
            for name in ("created_at", "expires_at", "retain_until")
        ),
        sa.Column("key_id", sa.String(255), nullable=False),
        sa.Column("envelope_version", sa.Integer(), nullable=False),
        *(
            sa.Column(name, sa.LargeBinary(), nullable=False)
            for name in ("wrapped_key", "nonce", "ciphertext")
        ),
        sa.CheckConstraint("kind = 'select'", name="ck_source_result_kind"),
        sa.CheckConstraint(
            "mode IN ('within_estimate','explicit_review')", name="ck_source_result_mode"
        ),
        sa.CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_source_result_statement"),
        sa.CheckConstraint("row_limit BETWEEN 1 AND 1000", name="ck_source_result_rows"),
        sa.CheckConstraint("row_count BETWEEN 0 AND row_limit", name="ck_source_result_count"),
        sa.CheckConstraint("column_count BETWEEN 1 AND 32", name="ck_source_result_columns"),
        *(
            sa.CheckConstraint(f"{name} ~ '^[0-9a-f]{{64}}$'", name=f"ck_source_result_{suffix}")
            for name, suffix in zip(
                digests, ("sql", "explain", "cost_envelope", "fresh_explain"), strict=True
            )
        ),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_source_result_dispatch",
        ),
        sa.CheckConstraint(
            "retain_until > created_at AND retain_until <= created_at + interval '1 hour'",
            name="ck_source_result_retention",
        ),
        sa.CheckConstraint("envelope_version = 1", name="ck_source_result_envelope"),
        sa.CheckConstraint("octet_length(nonce) = 12", name="ck_source_result_nonce"),
        sa.CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 131088", name="ck_source_result_ciphertext"
        ),
        sa.CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_source_result_wrapped_key"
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
        f"CREATE POLICY source_result_owner ON {table} USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute(f"""
        CREATE TRIGGER source_result_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON {table} FOR EACH STATEMENT
        EXECUTE FUNCTION public.querypilot_source_mapping_immutable()
    """)
    bindings = identifiers + (
        "statement_index",
        "row_limit",
        "sql_sha256",
        "explain_sha256",
        "envelope_sha256",
        "mode",
        "kind",
    )
    exact = " AND ".join(f"resolved.{name}=NEW.{name}" for name in bindings)
    op.execute(f"""
        CREATE FUNCTION public.querypilot_source_result_resolution_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM public.source_select_credential_resolutions resolved
                WHERE resolved.id=NEW.id AND {exact} AND resolved.kind='select'
                  AND resolved.expires_at>clock_timestamp()
                  AND NEW.created_at>=resolved.created_at AND NEW.expires_at<=resolved.expires_at
            ) THEN
                RAISE EXCEPTION 'source result requires exact current SELECT credential resolution'
                    USING ERRCODE='42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    for name, function in (
        ("resolution", "querypilot_source_result_resolution_guard"),
        ("effect", "querypilot_select_credential_guard"),
        ("cost", "querypilot_source_select_cost_guard"),
        ("estimate", "querypilot_source_cost_guard"),
        ("source", "querypilot_query_reservation_guard"),
    ):
        op.execute(
            f"CREATE TRIGGER source_result_{name}_guard BEFORE INSERT ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION public.{function}()"
        )


def downgrade() -> None:
    op.drop_table("source_result_records")
    op.execute("DROP FUNCTION public.querypilot_source_result_resolution_guard()")
