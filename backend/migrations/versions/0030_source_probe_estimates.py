"""Immutable protected estimates, not proof of an observed source connection."""

import sqlalchemy as sa
from alembic import op

revision = "0030_source_probe_estimates"
down_revision = "0029_source_probe_credentials"
branch_labels = None
depends_on = None


def upgrade() -> None:
    table = "source_probe_estimate_records"
    op.create_table(
        table,
        sa.Column("id", sa.Uuid(), primary_key=True),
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
        *(
            sa.Column(name, sa.DateTime(timezone=True), nullable=False)
            for name in ("created_at", "expires_at", "retain_until")
        ),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.Column("key_id", sa.String(255), nullable=False),
        sa.Column("envelope_version", sa.Integer(), nullable=False),
        *(
            sa.Column(name, sa.LargeBinary(), nullable=False)
            for name in ("wrapped_key", "nonce", "ciphertext")
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "id"],
            [
                "source_probe_issued_effects.organization_id",
                "source_probe_issued_effects.creator_membership_id",
                "source_probe_issued_effects.id",
            ],
            name="fk_probe_estimate_effect_owner",
        ),
        sa.ForeignKeyConstraint(
            ["id"],
            ["source_probe_credential_resolutions.id"],
            name="fk_probe_estimate_credential_resolution",
        ),
        sa.CheckConstraint("kind = 'plain_explain'", name="ck_probe_estimate_kind"),
        sa.CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_probe_estimate_statement"),
        sa.CheckConstraint("sql_sha256 ~ '^[0-9a-f]{64}$'", name="ck_probe_estimate_sql"),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_probe_estimate_dispatch_window",
        ),
        sa.CheckConstraint(
            "retain_until > created_at AND retain_until <= created_at + interval '1 hour'",
            name="ck_probe_estimate_retention",
        ),
        sa.CheckConstraint("envelope_version = 1", name="ck_probe_estimate_envelope"),
        sa.CheckConstraint("octet_length(nonce) = 12", name="ck_probe_estimate_nonce"),
        sa.CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400", name="ck_probe_estimate_ciphertext"
        ),
        sa.CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_probe_estimate_wrapped_key"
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
        f"CREATE POLICY probe_estimate_owner ON {table} "
        f"USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute(f"""
        CREATE TRIGGER probe_estimate_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON {table} FOR EACH STATEMENT
        EXECUTE FUNCTION public.querypilot_source_mapping_immutable()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_probe_estimate_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM public.source_probe_credential_resolutions resolved
                JOIN public.metric_plan_records plan ON plan.id=resolved.plan_id
                  AND plan.organization_id=resolved.organization_id
                  AND plan.creator_membership_id=resolved.creator_membership_id
                WHERE resolved.id=NEW.id AND resolved.organization_id=NEW.organization_id
                  AND resolved.creator_membership_id=NEW.creator_membership_id
                  AND resolved.job_id=NEW.job_id AND resolved.lease_token=NEW.lease_token
                  AND resolved.plan_id=NEW.plan_id AND resolved.source_id=NEW.source_id
                  AND resolved.mapping_id=NEW.mapping_id
                  AND resolved.credential_version_id=NEW.credential_version_id
                  AND resolved.statement_index=NEW.statement_index AND resolved.kind=NEW.kind
                  AND resolved.expires_at>clock_timestamp()
                  AND NEW.created_at>=resolved.created_at
                  AND NEW.expires_at<=resolved.expires_at
                  AND plan.catalog_version_id=NEW.catalog_version_id
            ) THEN
                RAISE EXCEPTION 'probe estimate requires exact current credential resolution'
                    USING ERRCODE='42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    for name, function in (
        ("resolution", "querypilot_probe_estimate_guard"),
        ("probe", "querypilot_probe_credential_guard"),
        ("reservation", "querypilot_source_probe_reservation_guard"),
        ("source", "querypilot_query_reservation_guard"),
    ):
        op.execute(
            f"CREATE TRIGGER probe_estimate_{name}_guard BEFORE INSERT ON {table} "
            f"FOR EACH ROW EXECUTE FUNCTION public.{function}()"
        )


def downgrade() -> None:
    op.drop_table("source_probe_estimate_records")
    op.execute("DROP FUNCTION public.querypilot_probe_estimate_guard()")
