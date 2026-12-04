"""Index bounded expired-session maintenance."""

from alembic import op

revision = "0005_session_retention"
down_revision = "0004_local_credentials"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_index("ix_auth_sessions_expiry", "auth_sessions", ["expires_at", "id"])


def downgrade() -> None:
    op.drop_index("ix_auth_sessions_expiry", table_name="auth_sessions")
