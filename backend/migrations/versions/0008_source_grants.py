"""Explicit revision-fenced source eligibility grants, not execution approval."""

import sqlalchemy as sa
from alembic import op

revision = "0008_source_grants"
down_revision = "0007_source_credentials"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "source_grants",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("scope", sa.String(16), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("membership_revision", sa.Integer(), nullable=False),
        sa.Column("source_revision", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "organization_id",
            "source_id",
            "membership_id",
            "scope",
            name="uq_source_grant_subject_scope",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id"],
            ["data_sources.organization_id", "data_sources.id"],
            name="fk_source_grant_same_source",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_source_grant_same_member",
        ),
        sa.CheckConstraint(
            "scope IN ('catalog.read', 'query.execute')", name="ck_source_grant_scope"
        ),
        sa.CheckConstraint(
            "revision >= 1 AND membership_revision >= 1 AND source_revision >= 1",
            name="ck_source_grant_revisions",
        ),
    )
    op.create_index(
        "ix_source_grants_source", "source_grants", ["organization_id", "source_id", "id"]
    )
    op.execute("ALTER TABLE source_grants ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE source_grants FORCE ROW LEVEL SECURITY")
    predicate = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
    )
    op.execute(
        f"CREATE POLICY tenant_isolation ON source_grants "
        f"USING ({predicate}) WITH CHECK ({predicate})"
    )


def downgrade() -> None:
    op.drop_table("source_grants")
