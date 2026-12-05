"""Bounded immutable owner cost authorizations, never SELECT-issued effects."""

import sqlalchemy as sa
from alembic import op

revision = "0032_source_cost_authorizations"
down_revision = "0031_source_probe_driver"
branch_labels = None
depends_on = None


def upgrade() -> None:
    table = "source_cost_authorizations"
    op.create_table(
        table,
        sa.Column(
            "id", sa.Uuid(), sa.ForeignKey("source_probe_driver_observations.id"), primary_key=True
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
        *(
            sa.Column(name, sa.String(64), nullable=False)
            for name in ("sql_sha256", "explain_sha256", "envelope_sha256")
        ),
        sa.Column("mode", sa.String(24), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "mode IN ('within_estimate','explicit_review')", name="ck_source_cost_mode"
        ),
        sa.CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_source_cost_statement"),
        sa.CheckConstraint("sql_sha256 ~ '^[0-9a-f]{64}$'", name="ck_source_cost_sql"),
        sa.CheckConstraint("explain_sha256 ~ '^[0-9a-f]{64}$'", name="ck_source_cost_explain"),
        sa.CheckConstraint("envelope_sha256 ~ '^[0-9a-f]{64}$'", name="ck_source_cost_envelope"),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '1 minute'",
            name="ck_source_cost_window",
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
        f"CREATE POLICY source_cost_owner ON {table} USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute(f"""
        CREATE TRIGGER source_cost_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON {table} FOR EACH STATEMENT
        EXECUTE FUNCTION public.querypilot_source_mapping_immutable()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_source_cost_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM public.source_probe_driver_observations driver
                JOIN public.source_probe_estimate_records estimate ON estimate.id=driver.id
                JOIN public.memberships member ON member.id=driver.creator_membership_id
                  AND member.organization_id=driver.organization_id
                WHERE driver.id=NEW.id AND driver.organization_id=NEW.organization_id
                  AND driver.creator_membership_id=NEW.creator_membership_id
                  AND driver.job_id=NEW.job_id AND driver.lease_token=NEW.lease_token
                  AND driver.plan_id=NEW.plan_id AND driver.source_id=NEW.source_id
                  AND driver.mapping_id=NEW.mapping_id
                  AND driver.credential_version_id=NEW.credential_version_id
                  AND driver.catalog_version_id=NEW.catalog_version_id
                  AND driver.statement_index=NEW.statement_index
                  AND driver.sql_sha256=NEW.sql_sha256 AND driver.kind='plain_explain'
                  AND NEW.created_at>=driver.created_at
                  AND NEW.expires_at<=estimate.retain_until
                  AND encode(sha256(estimate.ciphertext),'hex')=NEW.envelope_sha256
                  AND (NEW.mode='within_estimate' OR member.role='ADMIN')
            ) THEN
                RAISE EXCEPTION 'cost authorization requires exact driver and estimate'
                    USING ERRCODE='42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    for name, function in (
        ("estimate", "querypilot_source_cost_guard"),
        ("source", "querypilot_query_reservation_guard"),
    ):
        op.execute(
            f"CREATE TRIGGER source_cost_{name}_guard BEFORE INSERT ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION public.{function}()"
        )


def downgrade() -> None:
    op.drop_table("source_cost_authorizations")
    op.execute("DROP FUNCTION public.querypilot_source_cost_guard()")
