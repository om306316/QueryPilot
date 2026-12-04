"""Tenant-owned organizations, memberships, append-only audit and forced RLS."""

import sqlalchemy as sa
from alembic import op

revision = "0002_tenant_kernel"
down_revision = "0001_system_jobs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "users",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("email", sa.String(254), unique=True, nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "organizations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(120), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
    )
    op.create_table(
        "memberships",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id"), nullable=False),
        sa.Column("role", sa.String(16), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("organization_id", "id", name="uq_membership_organization_id"),
        sa.UniqueConstraint("organization_id", "user_id", name="uq_membership_organization_user"),
        sa.CheckConstraint("role IN ('ADMIN', 'ANALYST', 'VIEWER')", name="ck_membership_role"),
        sa.CheckConstraint("revision >= 1", name="ck_membership_revision"),
    )
    op.create_index(
        "ix_memberships_organization_created",
        "memberships",
        ["organization_id", "created_at", "id"],
    )
    op.create_table(
        "audit_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), sa.ForeignKey("organizations.id"), nullable=False),
        sa.Column("actor_membership_id", sa.Uuid(), nullable=False),
        sa.Column("action", sa.String(64), nullable=False),
        sa.Column("resource_id", sa.Uuid()),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "actor_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_audit_actor_same_organization",
        ),
        sa.CheckConstraint("outcome IN ('allowed', 'denied')", name="ck_audit_outcome"),
    )
    op.create_index(
        "ix_audit_organization_created", "audit_events", ["organization_id", "created_at", "id"]
    )
    for table, column in (
        ("organizations", "id"),
        ("memberships", "organization_id"),
        ("audit_events", "organization_id"),
    ):
        # Identifiers here are static migration constants, not client or model input.
        op.execute(f'ALTER TABLE "{table}" ENABLE ROW LEVEL SECURITY')
        op.execute(f'ALTER TABLE "{table}" FORCE ROW LEVEL SECURITY')
        predicate = (
            f"\"{column}\" = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
        )
        op.execute(
            f'CREATE POLICY tenant_isolation ON "{table}" '
            f"USING ({predicate}) WITH CHECK ({predicate})"
        )
    op.execute(
        """
        CREATE FUNCTION public.querypilot_audit_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'audit_events is append-only' USING ERRCODE = '42501';
        END;
        $$
        """
    )
    op.execute(
        """
        CREATE TRIGGER audit_events_immutable
        BEFORE UPDATE OR DELETE OR TRUNCATE ON audit_events
        FOR EACH STATEMENT EXECUTE FUNCTION public.querypilot_audit_immutable()
        """
    )


def downgrade() -> None:
    op.execute("DROP TRIGGER audit_events_immutable ON audit_events")
    op.execute("DROP FUNCTION public.querypilot_audit_immutable()")
    op.drop_index("ix_audit_organization_created", table_name="audit_events")
    op.drop_table("audit_events")
    op.drop_index("ix_memberships_organization_created", table_name="memberships")
    op.drop_table("memberships")
    op.drop_table("organizations")
    op.drop_table("users")
