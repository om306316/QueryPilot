"""Exact metric scope on immutable model key resolution records."""

import sqlalchemy as sa
from alembic import op

revision = "0024_metric_model_keys"
down_revision = "0023_metric_model_effects"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("model_key_resolutions", sa.Column("metric_consent_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        "fk_model_resolution_metric_consent_owner",
        "model_key_resolutions",
        "metric_model_consents",
        ["organization_id", "creator_membership_id", "metric_consent_id"],
        ["organization_id", "creator_membership_id", "id"],
    )
    op.execute("""
        CREATE OR REPLACE FUNCTION public.querypilot_question_key_scope_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE effect_metric uuid;
        BEGIN
            SELECT e.metric_consent_id INTO effect_metric
            FROM public.model_issued_effects e
            WHERE e.id = NEW.id AND e.organization_id = NEW.organization_id
              AND e.creator_membership_id = NEW.creator_membership_id;
            IF NOT FOUND THEN
                RETURN NEW;
            END IF;
            IF NEW.metric_consent_id IS DISTINCT FROM effect_metric THEN
                RAISE EXCEPTION 'question key resolution cannot accept metric scope'
                    USING ERRCODE = '42501';
            END IF;
            IF effect_metric IS NULL THEN
                RETURN NEW;
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM public.metric_model_consents c
                JOIN public.model_issued_effects e ON e.id = NEW.id
                  AND e.organization_id = c.organization_id
                  AND e.creator_membership_id = c.creator_membership_id
                  AND e.metric_consent_id = c.id AND e.consent_id = c.question_consent_id
                JOIN public.model_attempts attempt ON attempt.id = e.id
                  AND attempt.organization_id = c.organization_id
                  AND attempt.creator_membership_id = c.creator_membership_id
                  AND attempt.job_id = c.request_id
                JOIN public.memberships owner ON owner.id = c.creator_membership_id
                  AND owner.organization_id = c.organization_id
                JOIN public.metric_versions v ON v.id = c.metric_version_id
                  AND v.organization_id = c.organization_id AND v.source_id = c.source_id
                JOIN public.metric_approvals a ON a.version_id = v.id
                  AND a.organization_id = v.organization_id AND a.source_id = v.source_id
                JOIN public.source_catalog_heads h ON h.organization_id = v.organization_id
                  AND h.source_id = v.source_id AND h.version_id = v.catalog_version_id
                JOIN public.schema_versions catalog ON catalog.id = h.version_id
                  AND catalog.organization_id = h.organization_id
                  AND catalog.source_id = h.source_id
                JOIN public.data_sources s ON s.id = c.source_id
                  AND s.organization_id = c.organization_id
                JOIN public.source_grants g ON g.id = c.source_grant_id
                  AND g.source_id = c.source_id AND g.organization_id = c.organization_id
                  AND g.membership_id = c.creator_membership_id
                JOIN public.source_column_policies cp ON cp.id = c.column_policy_id
                  AND cp.source_id = g.source_id AND cp.organization_id = g.organization_id
                  AND cp.membership_id = g.membership_id AND cp.scope = g.scope
                WHERE c.id = NEW.metric_consent_id AND c.organization_id = NEW.organization_id
                  AND c.creator_membership_id = NEW.creator_membership_id
                  AND c.expires_at > clock_timestamp()
                  AND e.dispatch_deadline_at <= c.expires_at
                  AND owner.enabled AND owner.role = 'ADMIN'
                  AND v.catalog_version_id = c.catalog_version_id
                  AND v.metric_key = c.metric_key AND v.content_sha256 = c.content_sha256
                  AND s.revoked_at IS NULL AND s.revision = catalog.source_revision
                  AND s.current_credential_id = catalog.credential_version_id
                  AND g.enabled AND g.scope = 'catalog.read'
                  AND g.revision = c.source_grant_revision
                  AND g.membership_revision = owner.revision AND g.source_revision = s.revision
                  AND cp.enabled AND cp.revision = c.column_policy_revision
                  AND cp.eligibility_revision = g.revision AND cp.catalog_version_id = h.version_id
                  AND NOT EXISTS (
                      SELECT 1 FROM public.metric_versions newer
                      JOIN public.metric_approvals approved ON approved.version_id = newer.id
                        AND approved.organization_id = newer.organization_id
                        AND approved.source_id = newer.source_id
                      WHERE newer.organization_id = v.organization_id
                        AND newer.source_id = v.source_id AND newer.metric_key = v.metric_key
                        AND newer.revision > v.revision
                  )
            ) THEN
                RAISE EXCEPTION 'model metric key requires exact current metadata consent'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)


def downgrade() -> None:
    op.execute("""
        CREATE OR REPLACE FUNCTION public.querypilot_question_key_scope_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF EXISTS (
                SELECT 1 FROM public.model_issued_effects e
                WHERE e.id = NEW.id AND e.organization_id = NEW.organization_id
                  AND e.creator_membership_id = NEW.creator_membership_id
                  AND e.metric_consent_id IS NOT NULL
            ) THEN
                RAISE EXCEPTION 'question key resolution cannot accept metric scope'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.drop_constraint(
        "fk_model_resolution_metric_consent_owner",
        "model_key_resolutions",
        type_="foreignkey",
    )
    op.drop_column("model_key_resolutions", "metric_consent_id")
