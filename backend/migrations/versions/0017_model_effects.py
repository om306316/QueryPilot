"""Irreversible question-only model issued markers, without dispatch."""

import sqlalchemy as sa
from alembic import op

revision = "0017_model_effects"
down_revision = "0016_model_policy"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "model_issued_effects",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("consent_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("dispatch_deadline_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "id"],
            [
                "model_attempts.organization_id",
                "model_attempts.creator_membership_id",
                "model_attempts.id",
            ],
            name="fk_model_effect_attempt_owner",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "consent_id"],
            [
                "model_question_consents.organization_id",
                "model_question_consents.creator_membership_id",
                "model_question_consents.id",
            ],
            name="fk_model_effect_consent_owner",
        ),
        sa.CheckConstraint(
            "dispatch_deadline_at > created_at "
            "AND dispatch_deadline_at <= created_at + interval '60 seconds'",
            name="ck_model_effect_window",
        ),
    )
    op.execute("ALTER TABLE model_issued_effects ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE model_issued_effects FORCE ROW LEVEL SECURITY")
    predicate = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid "
        "AND creator_membership_id = "
        "NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid"
    )
    op.execute(
        f"CREATE POLICY model_effect_owner_isolation ON model_issued_effects "
        f"USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute("""
        CREATE FUNCTION public.querypilot_model_effect_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'model issued markers are immutable' USING ERRCODE = '42501';
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER model_effect_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON model_issued_effects FOR EACH STATEMENT
        EXECUTE FUNCTION public.querypilot_model_effect_immutable()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_model_effect_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
            request_key uuid;
            attempt_start timestamptz;
            lease_end timestamptz;
            job_end timestamptz;
            consent_end timestamptz;
            profile_end timestamptz;
        BEGIN
            SELECT j.id, j.lease_expires_at, j.deadline_at, a.created_at
            INTO request_key, lease_end, job_end, attempt_start
            FROM public.model_attempts a JOIN public.analysis_jobs j ON j.id = a.job_id
            WHERE a.id = NEW.id AND a.organization_id = NEW.organization_id
              AND a.creator_membership_id = NEW.creator_membership_id
              AND a.lease_token = j.lease_token AND j.status = 'running'
            FOR UPDATE OF j;
            IF NOT FOUND OR lease_end <= clock_timestamp() OR job_end <= clock_timestamp() THEN
                RAISE EXCEPTION 'model effect requires a live running lease'
                    USING ERRCODE = '42501';
            END IF;
            SELECT c.expires_at, p.expires_at INTO consent_end, profile_end
            FROM public.model_question_consents c
            JOIN public.model_profiles p ON p.id = c.profile_id
            JOIN public.model_attempts a ON a.id = NEW.id
            JOIN public.analysis_requests r ON r.id = c.request_id
            JOIN public.memberships owner ON owner.id = r.creator_membership_id
            JOIN public.users owner_user ON owner_user.id = owner.user_id
            JOIN public.memberships admin ON admin.id = p.creator_membership_id
            JOIN public.users admin_user ON admin_user.id = admin.user_id
            WHERE c.id = NEW.consent_id AND c.organization_id = NEW.organization_id
              AND c.creator_membership_id = NEW.creator_membership_id AND c.request_id = request_key
              AND (p.configuration->>'version') = 'provider-profile-v1'
              AND (p.configuration->>'provider') = a.provider
              AND (p.configuration->>'model_reference') = a.model_reference
              AND owner.enabled AND owner_user.enabled AND owner.revision = r.membership_revision
              AND owner_user.auth_revision = r.user_revision
              AND admin.enabled AND admin_user.enabled AND admin.role = 'ADMIN'
              AND admin.revision = p.membership_revision
              AND admin_user.auth_revision = p.user_revision
              AND NOT EXISTS (SELECT 1 FROM public.model_profile_revocations v
                              WHERE v.profile_id = p.id);
            IF NOT FOUND OR NEW.created_at > clock_timestamp() OR NEW.created_at < attempt_start
               OR NEW.dispatch_deadline_at <= clock_timestamp()
               OR NEW.dispatch_deadline_at > LEAST(lease_end, job_end, consent_end, profile_end)
               OR EXISTS (SELECT 1 FROM public.model_attempt_observations o
                          WHERE o.attempt_id = NEW.id) THEN
                RAISE EXCEPTION 'model effect requires unobserved attempt and current consent'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER model_effect_guard BEFORE INSERT ON model_issued_effects
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_model_effect_guard()
    """)


def downgrade() -> None:
    op.drop_table("model_issued_effects")
    op.execute("DROP FUNCTION public.querypilot_model_effect_guard()")
    op.execute("DROP FUNCTION public.querypilot_model_effect_immutable()")
