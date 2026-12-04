"""Local credentials and user-wide authentication revision."""

import sqlalchemy as sa
from alembic import op

revision = "0004_local_credentials"
down_revision = "0003_session_lifecycle"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "users", sa.Column("enabled", sa.Boolean(), nullable=False, server_default=sa.true())
    )
    op.add_column(
        "users", sa.Column("auth_revision", sa.Integer(), nullable=False, server_default="1")
    )
    op.add_column(
        "auth_sessions",
        sa.Column("user_revision", sa.Integer(), nullable=False, server_default="1"),
    )
    op.alter_column("users", "enabled", server_default=None)
    op.alter_column("users", "auth_revision", server_default=None)
    op.alter_column("auth_sessions", "user_revision", server_default=None)
    op.create_table(
        "local_credentials",
        sa.Column(
            "user_id",
            sa.Uuid(),
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            primary_key=True,
        ),
        sa.Column("password_hash", sa.String(512), nullable=False),
        sa.Column("changed_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("local_credentials")
    op.drop_column("auth_sessions", "user_revision")
    op.drop_column("users", "auth_revision")
    op.drop_column("users", "enabled")
