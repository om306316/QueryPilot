"""Immutable encrypted intake checkpoints without analytical completion."""

import sqlalchemy as sa
from alembic import op

revision = "0015_intake_checkpoints"
down_revision = "0014_model_attempts"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "intake_checkpoints",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("lease_token", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(16), nullable=False),
        sa.Column("model_calls", sa.Integer(), nullable=False),
        sa.Column("known_input_tokens", sa.Integer(), nullable=False),
        sa.Column("known_output_tokens", sa.Integer(), nullable=False),
        sa.Column("fully_observed", sa.Boolean(), nullable=False),
        sa.Column("key_id", sa.String(255), nullable=False),
        sa.Column("envelope_version", sa.Integer(), nullable=False),
        sa.Column("wrapped_key", sa.LargeBinary(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("job_id", name="uq_intake_checkpoint_job"),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "job_id", "lease_token"],
            [
                "analysis_jobs.organization_id",
                "analysis_jobs.creator_membership_id",
                "analysis_jobs.id",
                "analysis_jobs.lease_token",
            ],
            name="fk_intake_checkpoint_same_job_lease",
        ),
        sa.CheckConstraint(
            "status IN ('candidate', 'clarification', 'rejected', 'unsupported', 'failed')",
            name="ck_intake_checkpoint_status",
        ),
        sa.CheckConstraint("model_calls BETWEEN 0 AND 2", name="ck_intake_checkpoint_calls"),
        sa.CheckConstraint(
            "known_input_tokens BETWEEN 0 AND 200000000", name="ck_intake_checkpoint_input"
        ),
        sa.CheckConstraint(
            "known_output_tokens BETWEEN 0 AND 8192", name="ck_intake_checkpoint_output"
        ),
        sa.CheckConstraint("envelope_version = 1", name="ck_intake_checkpoint_envelope"),
        sa.CheckConstraint("octet_length(nonce) = 12", name="ck_intake_checkpoint_nonce"),
        sa.CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400",
            name="ck_intake_checkpoint_ciphertext",
        ),
        sa.CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384",
            name="ck_intake_checkpoint_wrapped_key",
        ),
    )
    op.execute("ALTER TABLE intake_checkpoints ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE intake_checkpoints FORCE ROW LEVEL SECURITY")
    predicate = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
        " AND creator_membership_id = "
        "NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid"
    )
    op.execute(
        f"CREATE POLICY intake_checkpoint_owner_isolation ON intake_checkpoints "
        f"USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute("""
        CREATE FUNCTION public.querypilot_intake_checkpoint_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'intake checkpoints are immutable' USING ERRCODE = '42501';
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER intake_checkpoint_immutable
        BEFORE UPDATE OR DELETE OR TRUNCATE ON intake_checkpoints
        FOR EACH STATEMENT EXECUTE FUNCTION public.querypilot_intake_checkpoint_immutable()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_intake_checkpoint_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
            calls integer;
            observed integer;
            inputs bigint;
            outputs bigint;
            lease_end timestamptz;
            job_end timestamptz;
        BEGIN
            SELECT lease_expires_at, deadline_at INTO lease_end, job_end
            FROM public.analysis_jobs
            WHERE id = NEW.job_id AND organization_id = NEW.organization_id
              AND creator_membership_id = NEW.creator_membership_id
              AND lease_token = NEW.lease_token AND status = 'running'
            FOR UPDATE;
            IF NOT FOUND OR lease_end <= clock_timestamp() OR job_end <= clock_timestamp() THEN
                RAISE EXCEPTION 'intake checkpoint requires a live running lease'
                    USING ERRCODE = '42501';
            END IF;
            SELECT COUNT(DISTINCT a.id),
                   COUNT(o.id) FILTER (WHERE o.input_tokens IS NOT NULL),
                   COALESCE(SUM(o.input_tokens::bigint), 0),
                   COALESCE(SUM(o.output_tokens::bigint), 0)
              INTO calls, observed, inputs, outputs
              FROM public.model_attempts a
              LEFT JOIN public.model_attempt_observations o ON o.attempt_id = a.id
              WHERE a.job_id = NEW.job_id;
            IF ROW(NEW.model_calls, NEW.known_input_tokens, NEW.known_output_tokens,
                   NEW.fully_observed) IS DISTINCT FROM
               ROW(calls, inputs, outputs, observed = calls) THEN
                RAISE EXCEPTION 'intake checkpoint accounting disagrees with ledger'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER intake_checkpoint_guard BEFORE INSERT ON intake_checkpoints
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_intake_checkpoint_guard()
    """)


def downgrade() -> None:
    op.drop_table("intake_checkpoints")
    op.execute("DROP FUNCTION public.querypilot_intake_checkpoint_guard()")
    op.execute("DROP FUNCTION public.querypilot_intake_checkpoint_immutable()")
