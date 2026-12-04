"""Explicit catalog-version and eligibility-fenced object/column policy."""

import sqlalchemy as sa
from alembic import op

revision = "0010_column_policies"
down_revision = "0009_schema_versions"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "source_column_policies",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("membership_id", sa.Uuid(), nullable=False),
        sa.Column("scope", sa.String(16), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("eligibility_revision", sa.Integer(), nullable=False),
        sa.Column("catalog_version_id", sa.Uuid(), nullable=False),
        sa.Column("policy_payload", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "organization_id",
            "source_id",
            "membership_id",
            "scope",
            name="uq_column_policy_subject_scope",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "membership_id", "scope"],
            [
                "source_grants.organization_id",
                "source_grants.source_id",
                "source_grants.membership_id",
                "source_grants.scope",
            ],
            name="fk_column_policy_same_eligibility",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "catalog_version_id"],
            ["schema_versions.organization_id", "schema_versions.source_id", "schema_versions.id"],
            name="fk_column_policy_same_catalog",
        ),
        sa.CheckConstraint(
            "scope IN ('catalog.read', 'query.execute')", name="ck_column_policy_scope"
        ),
        sa.CheckConstraint(
            "revision >= 1 AND eligibility_revision >= 1", name="ck_column_policy_revisions"
        ),
        sa.CheckConstraint(
            "octet_length(policy_payload) BETWEEN 1 AND 262144", name="ck_column_policy_bytes"
        ),
    )
    op.create_index(
        "ix_column_policies_source",
        "source_column_policies",
        ["organization_id", "source_id", "id"],
    )
    op.execute("ALTER TABLE source_column_policies ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE source_column_policies FORCE ROW LEVEL SECURITY")
    predicate = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
    )
    op.execute(
        f"CREATE POLICY tenant_isolation ON source_column_policies "
        f"USING ({predicate}) WITH CHECK ({predicate})"
    )


def downgrade() -> None:
    op.drop_table("source_column_policies")
