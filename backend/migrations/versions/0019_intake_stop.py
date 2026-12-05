"""Close intake authority atomically, without analytical success or lease renewal."""

from alembic import op

revision = "0019_intake_stop"
down_revision = "0018_model_credentials"
branch_labels = None
depends_on = None

_STATUS = (
    "status IN ('queued', 'running', 'cancel_requested', 'cancelled', "
    "'failed', 'expired', 'uncertain'{extra})"
)
_STATE = (
    "(status = 'queued' AND lease_token IS NULL AND finished_at IS NULL AND reason IS NULL) OR "
    "(status IN ('running', 'cancel_requested') AND lease_token IS NOT NULL "
    "AND finished_at IS NULL AND reason IS NULL) OR "
    "(status = 'cancelled' AND finished_at IS NOT NULL AND reason = 'owner_cancelled') OR "
    "(status = 'failed' AND lease_token IS NOT NULL AND finished_at IS NOT NULL "
    "AND reason = 'worker_failure') OR "
    "(status = 'expired' AND lease_token IS NULL AND finished_at IS NOT NULL "
    "AND reason = 'job_deadline') OR "
    "(status = 'uncertain' AND lease_token IS NOT NULL AND finished_at IS NOT NULL "
    "AND reason = 'lease_expired')"
)
_STOP_STATE = (
    " OR (status = 'intake_stopped' AND lease_token IS NOT NULL AND finished_at IS NOT NULL "
    "AND reason = 'intake_boundary')"
)


def _job_guard(*, allow_stop: bool) -> None:
    extra = ", 'intake_stopped'" if allow_stop else ""
    op.execute(f"""
        CREATE OR REPLACE FUNCTION public.querypilot_analysis_job_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF TG_OP IN ('DELETE', 'TRUNCATE') THEN
                RAISE EXCEPTION 'analysis jobs cannot be removed' USING ERRCODE = '42501';
            END IF;
            IF TG_OP = 'INSERT' THEN
                IF NEW.status <> 'queued' OR NEW.revision <> 1 THEN
                    RAISE EXCEPTION 'analysis job must begin queued' USING ERRCODE = '42501';
                END IF;
                RETURN NEW;
            END IF;
            IF ROW(NEW.id, NEW.organization_id, NEW.creator_membership_id,
                   NEW.created_at, NEW.deadline_at)
               IS DISTINCT FROM
               ROW(OLD.id, OLD.organization_id, OLD.creator_membership_id,
                   OLD.created_at, OLD.deadline_at) THEN
                RAISE EXCEPTION 'analysis job identity and deadline are immutable'
                    USING ERRCODE = '42501';
            END IF;
            IF NEW.revision <> OLD.revision + 1 THEN
                RAISE EXCEPTION 'analysis job revision must advance once' USING ERRCODE = '42501';
            END IF;
            IF OLD.lease_token IS NOT NULL AND
               ROW(NEW.lease_token, NEW.lease_expires_at) IS DISTINCT FROM
               ROW(OLD.lease_token, OLD.lease_expires_at) THEN
                RAISE EXCEPTION 'analysis job lease cannot be replaced' USING ERRCODE = '42501';
            END IF;
            IF OLD.status = 'queued' AND NEW.status <> 'running'
               AND NEW.lease_token IS NOT NULL THEN
                RAISE EXCEPTION 'analysis job lease requires a claim' USING ERRCODE = '42501';
            END IF;
            IF NOT (
                (OLD.status = 'queued' AND NEW.status IN ('running', 'cancelled', 'expired')) OR
                (OLD.status = 'running'
                    AND NEW.status IN ('cancel_requested', 'failed', 'uncertain'{extra})) OR
                (OLD.status = 'cancel_requested'
                    AND NEW.status IN ('cancelled', 'failed', 'uncertain'))
            ) THEN
                RAISE EXCEPTION 'analysis job transition is forbidden' USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)


def upgrade() -> None:
    op.drop_constraint("ck_analysis_job_status", "analysis_jobs", type_="check")
    op.drop_constraint("ck_analysis_job_state", "analysis_jobs", type_="check")
    op.create_check_constraint(
        "ck_analysis_job_status", "analysis_jobs", _STATUS.format(extra=", 'intake_stopped'")
    )
    op.create_check_constraint("ck_analysis_job_state", "analysis_jobs", _STATE + _STOP_STATE)
    _job_guard(allow_stop=True)
    op.execute("""
        CREATE FUNCTION public.querypilot_intake_stop_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        DECLARE
            calls integer;
            observed integer;
            inputs bigint;
            outputs bigint;
        BEGIN
            IF NEW.status <> 'intake_stopped' THEN
                RETURN NEW;
            END IF;
            IF OLD.status <> 'running'
              OR OLD.lease_expires_at <= clock_timestamp()
              OR OLD.deadline_at <= clock_timestamp()
              OR NEW.finished_at > clock_timestamp()
              OR NOT EXISTS (
                SELECT 1 FROM public.analysis_requests r
                JOIN public.memberships m ON m.id = r.creator_membership_id
                JOIN public.users u ON u.id = m.user_id
                WHERE r.id = NEW.id AND r.organization_id = NEW.organization_id
                  AND r.creator_membership_id = NEW.creator_membership_id
                  AND m.enabled AND u.enabled
                  AND m.revision = r.membership_revision AND u.auth_revision = r.user_revision
              ) THEN
                RAISE EXCEPTION 'intake stop requires current live authority'
                    USING ERRCODE = '42501';
            END IF;
            SELECT COUNT(DISTINCT a.id),
                   COUNT(o.id) FILTER (WHERE o.input_tokens IS NOT NULL),
                   COALESCE(SUM(o.input_tokens::bigint), 0),
                   COALESCE(SUM(o.output_tokens::bigint), 0)
              INTO calls, observed, inputs, outputs
              FROM public.model_attempts a
              LEFT JOIN public.model_attempt_observations o ON o.attempt_id = a.id
              WHERE a.job_id = NEW.id;
            IF NOT EXISTS (
                SELECT 1 FROM public.intake_checkpoints c
                WHERE c.job_id = NEW.id AND c.organization_id = NEW.organization_id
                  AND c.creator_membership_id = NEW.creator_membership_id
                  AND c.lease_token = NEW.lease_token
                  AND c.status IN ('clarification', 'rejected', 'unsupported', 'failed')
                  AND ROW(c.model_calls, c.known_input_tokens, c.known_output_tokens,
                          c.fully_observed) = ROW(calls, inputs, outputs, observed = calls)
            ) THEN
                RAISE EXCEPTION 'intake stop requires an agreeing non-candidate checkpoint'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER analysis_jobs_intake_stop_guard BEFORE UPDATE ON analysis_jobs
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_intake_stop_guard()
    """)


def downgrade() -> None:
    op.execute("""
        DO $$ BEGIN
            IF EXISTS (SELECT 1 FROM public.analysis_jobs WHERE status = 'intake_stopped') THEN
                RAISE EXCEPTION 'cannot downgrade while intake stop history exists';
            END IF;
        END; $$
    """)
    op.execute("DROP TRIGGER analysis_jobs_intake_stop_guard ON analysis_jobs")
    op.execute("DROP FUNCTION public.querypilot_intake_stop_guard()")
    _job_guard(allow_stop=False)
    op.drop_constraint("ck_analysis_job_status", "analysis_jobs", type_="check")
    op.drop_constraint("ck_analysis_job_state", "analysis_jobs", type_="check")
    op.create_check_constraint("ck_analysis_job_status", "analysis_jobs", _STATUS.format(extra=""))
    op.create_check_constraint("ck_analysis_job_state", "analysis_jobs", _STATE)
