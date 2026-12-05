"""Immutable trusted-driver observations linked to exact encrypted estimates."""

import sqlalchemy as sa
from alembic import op

revision = "0031_source_probe_driver"
down_revision = "0030_source_probe_estimates"
branch_labels = None
depends_on = None


def upgrade() -> None:
    table = "source_probe_driver_observations"
    op.create_table(
        table,
        sa.Column(
            "id", sa.Uuid(), sa.ForeignKey("source_probe_estimate_records.id"), primary_key=True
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
        sa.Column("sql_sha256", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.CheckConstraint("kind = 'plain_explain'", name="ck_probe_driver_kind"),
        sa.CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_probe_driver_statement"),
        sa.CheckConstraint("sql_sha256 ~ '^[0-9a-f]{64}$'", name="ck_probe_driver_sql"),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_probe_driver_window",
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
        f"CREATE POLICY probe_driver_owner ON {table} USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute(f"""
        CREATE TRIGGER probe_driver_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON {table} FOR EACH STATEMENT
        EXECUTE FUNCTION public.querypilot_source_mapping_immutable()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_probe_driver_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM public.source_probe_estimate_records estimate
                WHERE estimate.id=NEW.id AND estimate.organization_id=NEW.organization_id
                  AND estimate.creator_membership_id=NEW.creator_membership_id
                  AND estimate.job_id=NEW.job_id AND estimate.lease_token=NEW.lease_token
                  AND estimate.plan_id=NEW.plan_id AND estimate.source_id=NEW.source_id
                  AND estimate.mapping_id=NEW.mapping_id
                  AND estimate.credential_version_id=NEW.credential_version_id
                  AND estimate.catalog_version_id=NEW.catalog_version_id
                  AND estimate.statement_index=NEW.statement_index
                  AND estimate.sql_sha256=NEW.sql_sha256 AND estimate.kind=NEW.kind
                  AND estimate.created_at<=NEW.created_at
                  AND NEW.expires_at<=estimate.expires_at
            ) THEN
                RAISE EXCEPTION 'driver observation requires exact encrypted estimate'
                    USING ERRCODE='42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    for name, function in (
        ("estimate", "querypilot_probe_driver_guard"),
        ("resolution", "querypilot_probe_estimate_guard"),
        ("probe", "querypilot_probe_credential_guard"),
        ("reservation", "querypilot_source_probe_reservation_guard"),
        ("source", "querypilot_query_reservation_guard"),
    ):
        op.execute(
            f"CREATE TRIGGER probe_driver_{name}_guard BEFORE INSERT ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION public.{function}()"
        )


def downgrade() -> None:
    op.drop_table("source_probe_driver_observations")
    op.execute("DROP FUNCTION public.querypilot_probe_driver_guard()")
