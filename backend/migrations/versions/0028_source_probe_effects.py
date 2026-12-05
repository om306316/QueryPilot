"""Immutable issued plain-EXPLAIN probe intents, never SELECT approval."""

import sqlalchemy as sa
from alembic import op

revision = "0028_source_probe_effects"
down_revision = "0027_query_reservations"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "source_probe_issued_effects",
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
            )
        ),
        sa.Column("statement_index", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("kind", sa.String(16), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "id"],
            [
                "query_reservations.organization_id",
                "query_reservations.creator_membership_id",
                "query_reservations.id",
            ],
            name="fk_source_probe_reservation_owner",
        ),
        sa.CheckConstraint("kind = 'plain_explain'", name="ck_source_probe_kind"),
        sa.CheckConstraint("statement_index BETWEEN 0 AND 5", name="ck_source_probe_statement"),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_source_probe_window",
        ),
    )
    op.execute("ALTER TABLE source_probe_issued_effects ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE source_probe_issued_effects FORCE ROW LEVEL SECURITY")
    predicate = """
        organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid
        AND creator_membership_id =
            NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid
    """
    op.execute(
        f"CREATE POLICY source_probe_effect_owner ON source_probe_issued_effects "
        f"USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute("""
        CREATE TRIGGER source_probe_effect_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON source_probe_issued_effects FOR EACH STATEMENT
        EXECUTE FUNCTION public.querypilot_source_mapping_immutable()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_source_probe_reservation_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM public.query_reservations reservation
                WHERE reservation.id=NEW.id AND reservation.organization_id=NEW.organization_id
                  AND reservation.creator_membership_id=NEW.creator_membership_id
                  AND reservation.job_id=NEW.job_id AND reservation.lease_token=NEW.lease_token
                  AND reservation.plan_id=NEW.plan_id AND reservation.source_id=NEW.source_id
                  AND reservation.mapping_id=NEW.mapping_id
                  AND reservation.statement_index=NEW.statement_index
                  AND reservation.expires_at>clock_timestamp()
                  AND NEW.created_at>=reservation.created_at
                  AND NEW.expires_at<=reservation.expires_at AND NEW.kind='plain_explain'
            ) THEN
                RAISE EXCEPTION 'source probe requires current exact reservation'
                    USING ERRCODE='42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER source_probe_effect_reservation_guard BEFORE INSERT
        ON source_probe_issued_effects FOR EACH ROW
        EXECUTE FUNCTION public.querypilot_source_probe_reservation_guard()
    """)
    op.execute("""
        CREATE TRIGGER source_probe_effect_source_guard BEFORE INSERT
        ON source_probe_issued_effects FOR EACH ROW
        EXECUTE FUNCTION public.querypilot_query_reservation_guard()
    """)


def downgrade() -> None:
    op.drop_table("source_probe_issued_effects")
    op.execute("DROP FUNCTION public.querypilot_source_probe_reservation_guard()")
