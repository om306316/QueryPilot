"""Immutable owner-bound request registration, without queue delivery or execution."""

import sqlalchemy as sa
from alembic import op

revision = "0012_analysis_requests"
down_revision = "0011_analysis_questions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_question_owner_id",
        "analysis_questions",
        ["organization_id", "creator_membership_id", "id"],
    )
    op.create_table(
        "analysis_requests",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("question_id", sa.Uuid(), nullable=False),
        sa.Column("user_revision", sa.Integer(), nullable=False),
        sa.Column("membership_revision", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("question_id", name="uq_request_question"),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "question_id"],
            [
                "analysis_questions.organization_id",
                "analysis_questions.creator_membership_id",
                "analysis_questions.id",
            ],
            name="fk_request_same_question_owner",
        ),
        sa.CheckConstraint("user_revision >= 1", name="ck_request_user_revision"),
        sa.CheckConstraint("membership_revision >= 1", name="ck_request_membership_revision"),
    )
    op.execute("ALTER TABLE analysis_requests ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE analysis_requests FORCE ROW LEVEL SECURITY")
    predicate = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
        " AND creator_membership_id = "
        "NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid"
    )
    op.execute(
        f"CREATE POLICY analysis_request_owner_isolation ON analysis_requests "
        f"USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute("""
        CREATE FUNCTION public.querypilot_analysis_request_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'analysis requests cannot be removed or mutated'
                USING ERRCODE = '42501';
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER analysis_requests_immutable
        BEFORE UPDATE OR DELETE OR TRUNCATE ON analysis_requests
        FOR EACH STATEMENT EXECUTE FUNCTION public.querypilot_analysis_request_immutable()
    """)


def downgrade() -> None:
    op.drop_table("analysis_requests")
    op.execute("DROP FUNCTION public.querypilot_analysis_request_immutable()")
    op.drop_constraint("uq_question_owner_id", "analysis_questions", type_="unique")
