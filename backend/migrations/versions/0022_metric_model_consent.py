"""Explicit immutable admin-owner consent for a single approved metric definition."""

import sqlalchemy as sa
from alembic import op

revision = "0022_metric_model_consent"
down_revision = "0021_semantic_metrics"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "metric_model_consents",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("question_consent_id", sa.Uuid(), nullable=False),
        sa.Column("profile_id", sa.Uuid(), nullable=False),
        sa.Column("source_id", sa.Uuid(), nullable=False),
        sa.Column("catalog_version_id", sa.Uuid(), nullable=False),
        sa.Column("metric_version_id", sa.Uuid(), nullable=False),
        sa.Column("metric_key", sa.String(63), nullable=False),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("source_grant_id", sa.Uuid(), nullable=False),
        sa.Column("source_grant_revision", sa.Integer(), nullable=False),
        sa.Column("column_policy_id", sa.Uuid(), nullable=False),
        sa.Column("column_policy_revision", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("request_id", name="uq_metric_model_consent_request"),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "request_id"],
            [
                "analysis_requests.organization_id",
                "analysis_requests.creator_membership_id",
                "analysis_requests.id",
            ],
            name="fk_metric_model_request",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "question_consent_id"],
            [
                "model_question_consents.organization_id",
                "model_question_consents.creator_membership_id",
                "model_question_consents.id",
            ],
            name="fk_metric_model_question_consent",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "profile_id"],
            ["model_profiles.organization_id", "model_profiles.id"],
            name="fk_metric_model_profile",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "metric_version_id"],
            ["metric_versions.organization_id", "metric_versions.source_id", "metric_versions.id"],
            name="fk_metric_model_version",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "catalog_version_id"],
            ["schema_versions.organization_id", "schema_versions.source_id", "schema_versions.id"],
            name="fk_metric_model_catalog",
        ),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '300 seconds'",
            name="ck_metric_model_lifetime",
        ),
        sa.CheckConstraint(
            "source_grant_revision >= 1 AND column_policy_revision >= 1",
            name="ck_metric_model_revisions",
        ),
        sa.CheckConstraint("metric_key ~ '^[a-z][a-z0-9_]{0,62}$'", name="ck_metric_model_key"),
        sa.CheckConstraint("content_sha256 ~ '^[0-9a-f]{64}$'", name="ck_metric_model_digest"),
    )
    owner = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid "
        "AND creator_membership_id = "
        "NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid"
    )
    op.execute("ALTER TABLE metric_model_consents ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE metric_model_consents FORCE ROW LEVEL SECURITY")
    op.execute(
        "CREATE POLICY metric_model_consents_isolation ON metric_model_consents "
        f"USING ({owner}) WITH CHECK ({owner})"
    )
    op.execute("""
        CREATE TRIGGER metric_model_consents_immutable
        BEFORE UPDATE OR DELETE OR TRUNCATE ON metric_model_consents
        FOR EACH STATEMENT EXECUTE FUNCTION public.querypilot_model_policy_immutable()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_metric_model_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NEW.created_at > clock_timestamp() OR NEW.expires_at <= clock_timestamp()
            OR NOT EXISTS (
                SELECT 1 FROM public.analysis_requests r
                JOIN public.memberships m ON m.id = r.creator_membership_id
                  AND m.organization_id = r.organization_id
                JOIN public.users u ON u.id = m.user_id
                JOIN public.model_question_consents c ON c.request_id = r.id
                  AND c.organization_id = r.organization_id
                  AND c.creator_membership_id = r.creator_membership_id
                JOIN public.model_profiles p ON p.id = c.profile_id
                  AND p.organization_id = c.organization_id
                JOIN public.memberships pm ON pm.id = p.creator_membership_id
                  AND pm.organization_id = p.organization_id
                JOIN public.users pu ON pu.id = pm.user_id
                WHERE r.id = NEW.request_id AND r.organization_id = NEW.organization_id
                  AND r.creator_membership_id = NEW.creator_membership_id
                  AND m.enabled AND u.enabled AND m.role = 'ADMIN'
                  AND m.revision = r.membership_revision AND u.auth_revision = r.user_revision
                  AND c.id = NEW.question_consent_id AND c.profile_id = NEW.profile_id
                  AND c.expires_at > clock_timestamp() AND NEW.expires_at <= c.expires_at
                  AND p.expires_at > clock_timestamp() AND NEW.expires_at <= p.expires_at
                  AND pm.enabled AND pu.enabled AND pm.role = 'ADMIN'
                  AND pm.revision = p.membership_revision AND pu.auth_revision = p.user_revision
                  AND NOT EXISTS (SELECT 1 FROM public.model_profile_revocations revoked
                                  WHERE revoked.profile_id = p.id)
            ) OR NOT EXISTS (
                SELECT 1 FROM public.metric_versions v
                JOIN public.metric_approvals a ON a.version_id = v.id
                  AND a.organization_id = v.organization_id AND a.source_id = v.source_id
                JOIN public.source_catalog_heads h ON h.organization_id = v.organization_id
                  AND h.source_id = v.source_id AND h.version_id = v.catalog_version_id
                JOIN public.schema_versions catalog ON catalog.id = h.version_id
                  AND catalog.organization_id = h.organization_id
                  AND catalog.source_id = h.source_id
                JOIN public.data_sources s ON s.id = v.source_id
                  AND s.organization_id = v.organization_id
                JOIN public.source_grants g ON g.source_id = s.id
                  AND g.organization_id = s.organization_id
                JOIN public.memberships m ON m.id = g.membership_id
                  AND m.organization_id = g.organization_id
                JOIN public.source_column_policies cp ON cp.source_id = g.source_id
                  AND cp.organization_id = g.organization_id
                  AND cp.membership_id = g.membership_id AND cp.scope = g.scope
                WHERE v.organization_id = NEW.organization_id AND v.source_id = NEW.source_id
                  AND v.id = NEW.metric_version_id AND v.metric_key = NEW.metric_key
                  AND v.catalog_version_id = NEW.catalog_version_id
                  AND v.content_sha256 = NEW.content_sha256
                  AND s.revoked_at IS NULL AND s.revision = catalog.source_revision
                  AND s.current_credential_id = catalog.credential_version_id
                  AND g.membership_id = NEW.creator_membership_id AND g.enabled
                  AND g.scope = 'catalog.read' AND g.revision = NEW.source_grant_revision
                  AND g.id = NEW.source_grant_id AND cp.id = NEW.column_policy_id
                  AND g.membership_revision = m.revision AND g.source_revision = s.revision
                  AND cp.enabled AND cp.revision = NEW.column_policy_revision
                  AND cp.eligibility_revision = g.revision AND cp.catalog_version_id = h.version_id
                  AND NOT EXISTS (
                      SELECT 1 FROM public.metric_versions newer
                      JOIN public.metric_approvals approved ON approved.version_id = newer.id
                        AND approved.organization_id = newer.organization_id
                        AND approved.source_id = newer.source_id
                      WHERE newer.organization_id = v.organization_id
                        AND newer.source_id = v.source_id
                        AND newer.metric_key = v.metric_key AND newer.revision > v.revision
                  )
            ) THEN
                RAISE EXCEPTION 'metric model consent requires current owner and exact policy'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER metric_model_consents_guard BEFORE INSERT ON metric_model_consents
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_metric_model_guard()
    """)


def downgrade() -> None:
    op.drop_table("metric_model_consents")
    op.execute("DROP FUNCTION public.querypilot_metric_model_guard()")
