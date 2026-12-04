"""Organization-scoped, digest-only API key credentials."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006_api_keys"
down_revision = "0005_session_retention"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "api_keys",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(80), nullable=False),
        sa.Column("digest", sa.String(64), unique=True, nullable=False),
        sa.Column("scopes", postgresql.JSONB(), nullable=False),
        sa.Column("user_revision", sa.Integer(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True)),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_api_key_creator_same_organization",
        ),
        sa.CheckConstraint("user_revision >= 1 AND revision >= 1", name="ck_api_key_revision"),
        sa.CheckConstraint("expires_at > created_at", name="ck_api_key_lifetime"),
        sa.CheckConstraint(
            "jsonb_typeof(scopes) = 'array' AND jsonb_array_length(scopes) BETWEEN 1 AND 3 "
            """AND scopes <@ '["organization.read", "members.read", "audit.read"]'::jsonb""",
            name="ck_api_key_scopes",
        ),
    )
    op.create_index(
        "ix_api_keys_organization_created", "api_keys", ["organization_id", "created_at", "id"]
    )
    op.execute("ALTER TABLE api_keys ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE api_keys FORCE ROW LEVEL SECURITY")
    predicate = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
    )
    op.execute(
        f"CREATE POLICY tenant_isolation ON api_keys USING ({predicate}) WITH CHECK ({predicate})"
    )


def downgrade() -> None:
    op.drop_table("api_keys")
