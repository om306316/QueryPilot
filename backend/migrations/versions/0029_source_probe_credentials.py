"""Immutable one-time exact issued-probe credential resolutions."""

import sqlalchemy as sa
from alembic import op

revision = "0029_source_probe_credentials"
down_revision = "0028_source_probe_effects"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_source_probe_owner",
        "source_probe_issued_effects",
        ["organization_id", "creator_membership_id", "id"],
    )
    op.create_table(
        "source_probe_credential_resolutions",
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
            )
        ),
        sa.Column("statement_index", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "id"],
            [
                "source_probe_issued_effects.organization_id",
                "source_probe_issued_effects.creator_membership_id",
                "source_probe_issued_effects.id",
            ],
            name="fk_probe_credential_effect_owner",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "credential_version_id"],
            [
                "credential_versions.organization_id",
                "credential_versions.source_id",
                "credential_versions.id",
            ],
            name="fk_probe_credential_same_source",
        ),
        sa.CheckConstraint("kind = 'plain_explain'", name="ck_probe_credential_kind"),
        sa.CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_probe_credential_statement"),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_probe_credential_window",
        ),
    )
    table = "source_probe_credential_resolutions"
    op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
    predicate = """
        organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid
        AND creator_membership_id =
            NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid
    """
    op.execute(
        f"CREATE POLICY probe_credential_owner ON {table} "
        f"USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute(f"""
        CREATE TRIGGER probe_credential_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON {table} FOR EACH STATEMENT
        EXECUTE FUNCTION public.querypilot_source_mapping_immutable()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_probe_credential_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM public.source_probe_issued_effects probe
                JOIN public.metric_plan_records plan ON plan.id=probe.plan_id
                  AND plan.organization_id=probe.organization_id
                  AND plan.creator_membership_id=probe.creator_membership_id
                WHERE probe.id=NEW.id AND probe.organization_id=NEW.organization_id
                  AND probe.creator_membership_id=NEW.creator_membership_id
                  AND probe.job_id=NEW.job_id AND probe.lease_token=NEW.lease_token
                  AND probe.plan_id=NEW.plan_id AND probe.source_id=NEW.source_id
                  AND probe.mapping_id=NEW.mapping_id
                  AND probe.statement_index=NEW.statement_index
                  AND probe.kind=NEW.kind AND probe.kind='plain_explain'
                  AND probe.expires_at>clock_timestamp()
                  AND NEW.created_at>=probe.created_at
                  AND NEW.expires_at<=probe.expires_at
                  AND plan.credential_version_id=NEW.credential_version_id
            ) THEN
                RAISE EXCEPTION 'credential resolution requires current exact issued probe'
                    USING ERRCODE='42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute(f"""
        CREATE TRIGGER probe_credential_effect_guard BEFORE INSERT ON {table}
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_probe_credential_guard()
    """)
    op.execute(f"""
        CREATE TRIGGER probe_credential_reservation_guard BEFORE INSERT ON {table}
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_source_probe_reservation_guard()
    """)
    op.execute(f"""
        CREATE TRIGGER probe_credential_source_guard BEFORE INSERT ON {table}
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_query_reservation_guard()
    """)


def downgrade() -> None:
    op.drop_table("source_probe_credential_resolutions")
    op.execute("DROP FUNCTION public.querypilot_probe_credential_guard()")
    op.drop_constraint("uq_source_probe_owner", "source_probe_issued_effects", type_="unique")
