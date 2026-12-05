"""Bounded model reservations and immutable known/unknown usage observations."""

import sqlalchemy as sa
from alembic import op

revision = "0014_model_attempts"
down_revision = "0013_analysis_jobs"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "analysis_jobs",
        sa.Column("max_model_calls", sa.Integer(), nullable=False, server_default="2"),
    )
    op.add_column(
        "analysis_jobs",
        sa.Column("max_reported_tokens", sa.Integer(), nullable=False, server_default="8192"),
    )
    op.alter_column("analysis_jobs", "max_model_calls", server_default=None)
    op.alter_column("analysis_jobs", "max_reported_tokens", server_default=None)
    op.create_check_constraint(
        "ck_job_model_calls", "analysis_jobs", "max_model_calls BETWEEN 1 AND 2"
    )
    op.create_check_constraint(
        "ck_job_token_budget", "analysis_jobs", "max_reported_tokens BETWEEN 1 AND 32768"
    )
    op.create_unique_constraint(
        "uq_job_owner_lease",
        "analysis_jobs",
        ["organization_id", "creator_membership_id", "id", "lease_token"],
    )
    op.create_table(
        "model_attempts",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("lease_token", sa.Uuid(), nullable=False),
        sa.Column("number", sa.Integer(), nullable=False),
        sa.Column("provider", sa.String(16), nullable=False),
        sa.Column("model_reference", sa.String(128), nullable=False),
        sa.Column("requested_output_tokens", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "organization_id", "creator_membership_id", "id", name="uq_model_attempt_owner"
        ),
        sa.UniqueConstraint("job_id", "number", name="uq_model_attempt_number"),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "job_id", "lease_token"],
            [
                "analysis_jobs.organization_id",
                "analysis_jobs.creator_membership_id",
                "analysis_jobs.id",
                "analysis_jobs.lease_token",
            ],
            name="fk_model_attempt_same_job_lease",
        ),
        sa.CheckConstraint("number BETWEEN 1 AND 2", name="ck_model_attempt_number"),
        sa.CheckConstraint(
            "requested_output_tokens BETWEEN 1 AND 4096", name="ck_model_attempt_output"
        ),
        sa.CheckConstraint(
            "provider IN ('openai', 'azure_openai')", name="ck_model_attempt_provider"
        ),
        sa.CheckConstraint(
            "model_reference ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'",
            name="ck_model_attempt_reference",
        ),
    )
    op.create_table(
        "model_attempt_observations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("attempt_id", sa.Uuid(), nullable=False),
        sa.Column("slot", sa.Integer(), nullable=False),
        sa.Column("outcome", sa.String(16), nullable=False),
        sa.Column("failure_code", sa.String(32)),
        sa.Column("input_tokens", sa.Integer()),
        sa.Column("output_tokens", sa.Integer()),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("attempt_id", "slot", name="uq_model_observation_slot"),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "attempt_id"],
            [
                "model_attempts.organization_id",
                "model_attempts.creator_membership_id",
                "model_attempts.id",
            ],
            name="fk_model_observation_same_owner",
        ),
        sa.CheckConstraint("slot BETWEEN 1 AND 2", name="ck_model_observation_slot"),
        sa.CheckConstraint(
            "(input_tokens IS NULL) = (output_tokens IS NULL)",
            name="ck_model_observation_usage_pair",
        ),
        sa.CheckConstraint(
            "input_tokens IS NULL OR input_tokens BETWEEN 0 AND 100000000",
            name="ck_model_observation_input",
        ),
        sa.CheckConstraint(
            "output_tokens IS NULL OR output_tokens BETWEEN 0 AND 100000000",
            name="ck_model_observation_output",
        ),
        sa.CheckConstraint(
            "(outcome = 'succeeded' AND failure_code IS NULL AND input_tokens IS NOT NULL) "
            "OR (outcome = 'failed' AND failure_code IS NOT NULL) "
            "OR (outcome = 'cancelled' AND failure_code IS NULL)",
            name="ck_model_observation_outcome",
        ),
        sa.CheckConstraint(
            "outcome IN ('succeeded', 'failed', 'cancelled')",
            name="ck_model_observation_outcome_kind",
        ),
        sa.CheckConstraint(
            "failure_code IS NULL OR failure_code IN ('disabled', 'closed', 'request_invalid', "
            "'transport', 'timeout', 'rate_limited', 'rejected', 'response_invalid', "
            "'output_invalid', 'refused', 'incomplete', 'response_limit')",
            name="ck_model_observation_failure",
        ),
    )
    predicate = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
        " AND creator_membership_id = "
        "NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid"
    )
    for table in ("model_attempts", "model_attempt_observations"):
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
        op.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
        op.execute(
            f"CREATE POLICY {table}_owner_isolation ON {table} "
            f"USING ({predicate}) WITH CHECK ({predicate})"
        )
    op.execute("""
        CREATE FUNCTION public.querypilot_job_budget_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF ROW(NEW.max_model_calls, NEW.max_reported_tokens) IS DISTINCT FROM
               ROW(OLD.max_model_calls, OLD.max_reported_tokens) THEN
                RAISE EXCEPTION 'analysis job model budgets are immutable'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER analysis_jobs_budget_guard BEFORE UPDATE ON analysis_jobs
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_job_budget_immutable()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_model_records_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'model accounting records are immutable' USING ERRCODE = '42501';
        END; $$
    """)
    for table in ("model_attempts", "model_attempt_observations"):
        op.execute(
            f"CREATE TRIGGER {table}_immutable BEFORE UPDATE OR DELETE OR TRUNCATE "
            f"ON {table} FOR EACH STATEMENT "
            "EXECUTE FUNCTION public.querypilot_model_records_immutable()"
        )
    op.execute("""
        CREATE FUNCTION public.querypilot_model_reservation_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
            job_record public.analysis_jobs%ROWTYPE;
            last_number integer;
            known_tokens bigint;
        BEGIN
            SELECT * INTO job_record FROM public.analysis_jobs
            WHERE id = NEW.job_id AND organization_id = NEW.organization_id
              AND creator_membership_id = NEW.creator_membership_id
              AND lease_token = NEW.lease_token AND status = 'running'
              AND lease_expires_at > clock_timestamp() AND deadline_at > clock_timestamp();
            IF NOT FOUND THEN
                RAISE EXCEPTION 'model reservation requires a live running lease'
                    USING ERRCODE = '42501';
            END IF;
            SELECT COALESCE(MAX(number), 0) INTO last_number FROM public.model_attempts
            WHERE job_id = NEW.job_id;
            IF NEW.number <> last_number + 1 OR NEW.number > job_record.max_model_calls THEN
                RAISE EXCEPTION 'model reservation call budget exceeded' USING ERRCODE = '42501';
            END IF;
            IF EXISTS (
                SELECT 1 FROM public.model_attempts a WHERE a.job_id = NEW.job_id AND NOT EXISTS (
                    SELECT 1 FROM public.model_attempt_observations o
                    WHERE o.attempt_id = a.id AND o.input_tokens IS NOT NULL
                )
            ) THEN
                RAISE EXCEPTION 'model reservation prior usage is unknown' USING ERRCODE = '42501';
            END IF;
            SELECT COALESCE(SUM(o.input_tokens::bigint + o.output_tokens), 0)
              INTO known_tokens FROM public.model_attempt_observations o
              JOIN public.model_attempts a ON a.id = o.attempt_id WHERE a.job_id = NEW.job_id;
            IF known_tokens >= job_record.max_reported_tokens THEN
                RAISE EXCEPTION 'model reservation token budget exceeded' USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER model_attempts_reservation_guard BEFORE INSERT ON model_attempts
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_model_reservation_guard()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_model_observation_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
            attempt_record public.model_attempts%ROWTYPE;
            prior_record public.model_attempt_observations%ROWTYPE;
        BEGIN
            SELECT * INTO attempt_record FROM public.model_attempts
            WHERE id = NEW.attempt_id AND organization_id = NEW.organization_id
              AND creator_membership_id = NEW.creator_membership_id;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'model observation attempt is unavailable' USING ERRCODE = '42501';
            END IF;
            IF NEW.output_tokens > attempt_record.requested_output_tokens THEN
                RAISE EXCEPTION 'model observation contradicts output reservation'
                    USING ERRCODE = '42501';
            END IF;
            SELECT * INTO prior_record FROM public.model_attempt_observations
            WHERE attempt_id = NEW.attempt_id AND slot = 1;
            IF (NOT FOUND AND NEW.slot <> 1) OR
               (FOUND AND (NEW.slot <> 2 OR prior_record.input_tokens IS NOT NULL
                   OR NEW.input_tokens IS NULL
                   OR NEW.outcome IS DISTINCT FROM prior_record.outcome
                   OR NEW.failure_code IS DISTINCT FROM prior_record.failure_code)) THEN
                RAISE EXCEPTION 'model observation history cannot be replaced'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER model_observation_guard BEFORE INSERT ON model_attempt_observations
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_model_observation_guard()
    """)


def downgrade() -> None:
    op.drop_table("model_attempt_observations")
    op.drop_table("model_attempts")
    op.execute("DROP FUNCTION public.querypilot_model_observation_guard()")
    op.execute("DROP FUNCTION public.querypilot_model_reservation_guard()")
    op.execute("DROP FUNCTION public.querypilot_model_records_immutable()")
    op.execute("DROP TRIGGER analysis_jobs_budget_guard ON analysis_jobs")
    op.execute("DROP FUNCTION public.querypilot_job_budget_immutable()")
    op.drop_constraint("uq_job_owner_lease", "analysis_jobs", type_="unique")
    op.drop_constraint("ck_job_token_budget", "analysis_jobs", type_="check")
    op.drop_constraint("ck_job_model_calls", "analysis_jobs", type_="check")
    op.drop_column("analysis_jobs", "max_reported_tokens")
    op.drop_column("analysis_jobs", "max_model_calls")
