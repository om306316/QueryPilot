"""Immutable provider policies and request-owner question-text consent."""

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision = "0016_model_policy"
down_revision = "0015_intake_checkpoints"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "model_profiles",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("slot", sa.Integer(), nullable=False),
        sa.Column("user_revision", sa.Integer(), nullable=False),
        sa.Column("membership_revision", sa.Integer(), nullable=False),
        sa.Column("configuration", JSONB(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("organization_id", "id", name="uq_model_profile_tenant"),
        sa.UniqueConstraint("organization_id", "slot", name="uq_model_profile_slot"),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_model_profile_creator",
        ),
        sa.CheckConstraint("slot BETWEEN 1 AND 100", name="ck_model_profile_slot"),
        sa.CheckConstraint("user_revision >= 1", name="ck_model_profile_user_revision"),
        sa.CheckConstraint("membership_revision >= 1", name="ck_model_profile_member_revision"),
        sa.CheckConstraint(
            "jsonb_typeof(configuration) = 'object'", name="ck_model_profile_config"
        ),
        sa.CheckConstraint(
            "octet_length(configuration::text) BETWEEN 1 AND 2048",
            name="ck_model_profile_config_bytes",
        ),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '7 days'",
            name="ck_model_profile_lifetime",
        ),
    )
    op.create_table(
        "model_profile_revocations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("profile_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("profile_id", name="uq_model_profile_revocation"),
        sa.ForeignKeyConstraint(
            ["organization_id", "profile_id"],
            ["model_profiles.organization_id", "model_profiles.id"],
            name="fk_model_revocation_same_tenant",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_model_revocation_creator",
        ),
    )
    op.create_table(
        "model_question_consents",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("request_id", sa.Uuid(), nullable=False),
        sa.Column("profile_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("request_id", name="uq_model_consent_request"),
        sa.UniqueConstraint(
            "organization_id", "creator_membership_id", "id", name="uq_model_consent_owner"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "request_id"],
            [
                "analysis_requests.organization_id",
                "analysis_requests.creator_membership_id",
                "analysis_requests.id",
            ],
            name="fk_model_consent_request_owner",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "profile_id"],
            ["model_profiles.organization_id", "model_profiles.id"],
            name="fk_model_consent_profile_tenant",
        ),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '300 seconds'",
            name="ck_model_consent_lifetime",
        ),
    )
    tenant = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
    )
    owner = (
        "creator_membership_id = "
        "NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid"
    )
    for table in ("model_profiles", "model_profile_revocations", "model_question_consents"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        read = f"{tenant} AND {owner}" if table == "model_question_consents" else tenant
        op.execute(
            f"CREATE POLICY {table}_isolation ON {table} "
            f"USING ({read}) WITH CHECK ({tenant} AND {owner})"
        )
    op.execute("""
        CREATE FUNCTION public.querypilot_model_policy_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'model policy records are immutable' USING ERRCODE = '42501';
        END; $$
    """)
    for table in ("model_profiles", "model_profile_revocations", "model_question_consents"):
        op.execute(
            f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION public.querypilot_model_policy_immutable()"
        )
    op.execute("""
        CREATE FUNCTION public.querypilot_model_profile_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NEW.created_at > clock_timestamp() OR NEW.expires_at <= clock_timestamp()
            OR NOT EXISTS (
                SELECT 1 FROM public.memberships m JOIN public.users u ON u.id = m.user_id
                WHERE m.organization_id = NEW.organization_id AND m.id = NEW.creator_membership_id
                  AND m.enabled AND u.enabled AND m.role = 'ADMIN'
                  AND m.revision = NEW.membership_revision AND u.auth_revision = NEW.user_revision
            ) THEN
                RAISE EXCEPTION 'model profile requires current administrator'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER model_profile_guard BEFORE INSERT ON model_profiles
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_model_profile_guard()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_model_revocation_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM public.memberships m JOIN public.users u ON u.id = m.user_id
                WHERE m.id = NEW.creator_membership_id AND m.organization_id = NEW.organization_id
                  AND m.enabled AND u.enabled AND m.role = 'ADMIN'
            ) THEN
                RAISE EXCEPTION 'model revocation requires current administrator'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER model_revocation_guard BEFORE INSERT ON model_profile_revocations
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_model_revocation_guard()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_model_consent_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NEW.created_at > clock_timestamp() OR NEW.expires_at <= clock_timestamp()
            OR NOT EXISTS (
                SELECT 1 FROM public.analysis_requests r
                JOIN public.memberships m ON m.id = r.creator_membership_id
                JOIN public.users u ON u.id = m.user_id
                WHERE r.id = NEW.request_id AND r.organization_id = NEW.organization_id
                  AND r.creator_membership_id = NEW.creator_membership_id
                  AND m.enabled AND u.enabled AND m.revision = r.membership_revision
                  AND u.auth_revision = r.user_revision
            ) OR NOT EXISTS (
                SELECT 1 FROM public.model_profiles p
                JOIN public.memberships m ON m.id = p.creator_membership_id
                JOIN public.users u ON u.id = m.user_id
                WHERE p.id = NEW.profile_id AND p.organization_id = NEW.organization_id
                  AND p.expires_at > clock_timestamp() AND NEW.expires_at <= p.expires_at
                  AND m.enabled AND u.enabled AND m.role = 'ADMIN'
                  AND m.revision = p.membership_revision AND u.auth_revision = p.user_revision
                  AND NOT EXISTS (SELECT 1 FROM public.model_profile_revocations v
                                  WHERE v.profile_id = p.id)
            ) THEN
                RAISE EXCEPTION 'model consent requires current request and profile'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER model_consent_guard BEFORE INSERT ON model_question_consents
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_model_consent_guard()
    """)


def downgrade() -> None:
    op.drop_table("model_question_consents")
    op.drop_table("model_profile_revocations")
    op.drop_table("model_profiles")
    op.execute("DROP FUNCTION public.querypilot_model_consent_guard()")
    op.execute("DROP FUNCTION public.querypilot_model_profile_guard()")
    op.execute("DROP FUNCTION public.querypilot_model_revocation_guard()")
    op.execute("DROP FUNCTION public.querypilot_model_policy_immutable()")
