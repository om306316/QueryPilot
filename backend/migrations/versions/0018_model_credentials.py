"""Protected exact-version model keys and one-time authorized resolution."""

import sqlalchemy as sa
from alembic import op

revision = "0018_model_credentials"
down_revision = "0017_model_effects"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_model_effect_owner",
        "model_issued_effects",
        ["organization_id", "creator_membership_id", "id"],
    )
    op.create_table(
        "model_credentials",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("slot", sa.Integer(), nullable=False),
        sa.Column("user_revision", sa.Integer(), nullable=False),
        sa.Column("membership_revision", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("key_id", sa.String(255), nullable=False),
        sa.Column("envelope_version", sa.Integer(), nullable=False),
        sa.Column("wrapped_key", sa.LargeBinary(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.UniqueConstraint("organization_id", "slot", name="uq_model_credential_slot"),
        sa.UniqueConstraint("organization_id", "id", name="uq_model_credential_tenant"),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id"],
            ["memberships.organization_id", "memberships.id"],
            name="fk_model_credential_creator",
        ),
        sa.CheckConstraint("slot BETWEEN 1 AND 100", name="ck_model_credential_slot"),
        sa.CheckConstraint("user_revision >= 1", name="ck_model_credential_user_revision"),
        sa.CheckConstraint("membership_revision >= 1", name="ck_model_credential_member_revision"),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '7 days'",
            name="ck_model_credential_lifetime",
        ),
        sa.CheckConstraint("envelope_version = 1", name="ck_model_credential_envelope"),
        sa.CheckConstraint("octet_length(nonce) = 12", name="ck_model_credential_nonce"),
        sa.CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400", name="ck_model_credential_ciphertext"
        ),
        sa.CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_model_credential_wrapped_key"
        ),
    )
    op.create_table(
        "model_key_resolutions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("credential_id", sa.Uuid(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "id"],
            [
                "model_issued_effects.organization_id",
                "model_issued_effects.creator_membership_id",
                "model_issued_effects.id",
            ],
            name="fk_model_resolution_effect_owner",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "credential_id"],
            ["model_credentials.organization_id", "model_credentials.id"],
            name="fk_model_resolution_credential_tenant",
        ),
    )
    tenant = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
    )
    owner = (
        "creator_membership_id = "
        "NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid"
    )
    for table in ("model_credentials", "model_key_resolutions"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        read = tenant if table == "model_credentials" else f"{tenant} AND {owner}"
        op.execute(
            f"CREATE POLICY {table}_isolation ON {table} USING ({read}) "
            f"WITH CHECK ({tenant} AND {owner})"
        )
    op.execute("""
        CREATE FUNCTION public.querypilot_model_key_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'model key records are immutable' USING ERRCODE = '42501';
        END; $$
    """)
    for table in ("model_credentials", "model_key_resolutions"):
        op.execute(
            f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE OR TRUNCATE ON {table} "
            "FOR EACH STATEMENT EXECUTE FUNCTION public.querypilot_model_key_immutable()"
        )
    op.execute("""
        CREATE FUNCTION public.querypilot_model_key_registration_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NEW.created_at > clock_timestamp() OR NEW.expires_at <= clock_timestamp()
            OR NOT EXISTS (
                SELECT 1 FROM public.memberships m JOIN public.users u ON u.id = m.user_id
                WHERE m.id = NEW.creator_membership_id AND m.organization_id = NEW.organization_id
                  AND m.enabled AND u.enabled AND m.role = 'ADMIN'
                  AND m.revision = NEW.membership_revision AND u.auth_revision = NEW.user_revision
            ) THEN
                RAISE EXCEPTION 'model key registration requires current administrator'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER model_key_registration_guard BEFORE INSERT ON model_credentials
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_model_key_registration_guard()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_model_key_resolution_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
            lease_end timestamptz;
            job_end timestamptz;
        BEGIN
            SELECT j.lease_expires_at, j.deadline_at INTO lease_end, job_end
            FROM public.model_issued_effects e JOIN public.model_attempts a ON a.id = e.id
            JOIN public.analysis_jobs j ON j.id = a.job_id
            WHERE e.id = NEW.id AND e.organization_id = NEW.organization_id
              AND e.creator_membership_id = NEW.creator_membership_id
              AND j.lease_token = a.lease_token AND j.status = 'running'
            FOR UPDATE OF j;
            IF NOT FOUND OR lease_end <= clock_timestamp() OR job_end <= clock_timestamp()
            OR NEW.created_at > clock_timestamp() OR NOT EXISTS (
                SELECT 1 FROM public.model_issued_effects e
                JOIN public.model_question_consents c ON c.id = e.consent_id
                JOIN public.model_profiles p ON p.id = c.profile_id
                JOIN public.model_credentials k ON k.id = NEW.credential_id
                JOIN public.analysis_requests r ON r.id = c.request_id
                JOIN public.memberships owner ON owner.id = r.creator_membership_id
                JOIN public.users owner_user ON owner_user.id = owner.user_id
                JOIN public.memberships admin ON admin.id = p.creator_membership_id
                JOIN public.users admin_user ON admin_user.id = admin.user_id
                JOIN public.memberships key_admin ON key_admin.id = k.creator_membership_id
                JOIN public.users key_user ON key_user.id = key_admin.user_id
                WHERE e.id = NEW.id AND k.organization_id = NEW.organization_id
                  AND (p.configuration->>'credential_version_id') = NEW.credential_id::text
                  AND e.dispatch_deadline_at > clock_timestamp()
                  AND c.expires_at > clock_timestamp()
                  AND p.expires_at > clock_timestamp() AND k.expires_at > clock_timestamp()
                  AND owner.enabled AND owner_user.enabled
                  AND owner.revision = r.membership_revision
                  AND owner_user.auth_revision = r.user_revision
                  AND admin.enabled AND admin_user.enabled AND admin.role = 'ADMIN'
                  AND admin.revision = p.membership_revision
                  AND admin_user.auth_revision = p.user_revision
                  AND key_admin.enabled AND key_user.enabled AND key_admin.role = 'ADMIN'
                  AND key_admin.revision = k.membership_revision
                  AND key_user.auth_revision = k.user_revision
                  AND NOT EXISTS (SELECT 1 FROM public.model_attempt_observations o
                                  WHERE o.attempt_id = e.id)
                  AND NOT EXISTS (SELECT 1 FROM public.model_profile_revocations v
                                  WHERE v.profile_id = p.id)
            ) THEN
                RAISE EXCEPTION 'model key resolution requires current issued authority'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER model_key_resolution_guard BEFORE INSERT ON model_key_resolutions
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_model_key_resolution_guard()
    """)


def downgrade() -> None:
    op.drop_table("model_key_resolutions")
    op.drop_table("model_credentials")
    op.execute("DROP FUNCTION public.querypilot_model_key_resolution_guard()")
    op.execute("DROP FUNCTION public.querypilot_model_key_registration_guard()")
    op.execute("DROP FUNCTION public.querypilot_model_key_immutable()")
    op.drop_constraint("uq_model_effect_owner", "model_issued_effects", type_="unique")
