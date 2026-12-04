"""Owner-scoped immutable encrypted analysis questions, without analytical dispatch."""

import sqlalchemy as sa
from alembic import op

revision = "0011_analysis_questions"
down_revision = "0010_column_policies"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "analysis_questions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("slot", sa.Integer(), nullable=False),
        sa.Column("key_id", sa.String(255), nullable=False),
        sa.Column("envelope_version", sa.Integer(), nullable=False),
        sa.Column("wrapped_key", sa.LargeBinary(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "organization_id", "creator_membership_id", "slot", name="uq_question_owner_slot"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_question_same_creator",
        ),
        sa.CheckConstraint("slot BETWEEN 1 AND 100", name="ck_question_slot"),
        sa.CheckConstraint("envelope_version = 1", name="ck_question_envelope_version"),
        sa.CheckConstraint("octet_length(nonce) = 12", name="ck_question_nonce"),
        sa.CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400", name="ck_question_ciphertext"
        ),
        sa.CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_question_wrapped_key"
        ),
    )
    op.execute("ALTER TABLE analysis_questions ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE analysis_questions FORCE ROW LEVEL SECURITY")
    predicate = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
        " AND creator_membership_id = "
        "NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid"
    )
    op.execute(
        f"CREATE POLICY question_owner_isolation ON analysis_questions "
        f"USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute("""
        CREATE FUNCTION public.querypilot_question_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'analysis questions cannot be removed or mutated'
                USING ERRCODE = '42501';
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER analysis_questions_immutable
        BEFORE UPDATE OR DELETE OR TRUNCATE ON analysis_questions
        FOR EACH STATEMENT EXECUTE FUNCTION public.querypilot_question_immutable()
    """)


def downgrade() -> None:
    op.drop_table("analysis_questions")
    op.execute("DROP FUNCTION public.querypilot_question_immutable()")
