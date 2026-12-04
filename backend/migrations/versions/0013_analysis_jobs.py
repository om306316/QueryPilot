"""Owner-scoped bounded job control, without external dispatch or successful outputs."""

import sqlalchemy as sa
from alembic import op

revision = "0013_analysis_jobs"
down_revision = "0012_analysis_requests"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_unique_constraint(
        "uq_request_owner_id",
        "analysis_requests",
        ["organization_id", "creator_membership_id", "id"],
    )
    op.create_table(
        "analysis_jobs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("organization_id", sa.Uuid(), nullable=False),
        sa.Column("creator_membership_id", sa.Uuid(), nullable=False),
        sa.Column("status", sa.String(24), nullable=False),
        sa.Column("revision", sa.Integer(), nullable=False),
        sa.Column("lease_token", sa.Uuid()),
        sa.Column("lease_expires_at", sa.DateTime(timezone=True)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("deadline_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("reason", sa.String(24)),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "id"],
            [
                "analysis_requests.organization_id",
                "analysis_requests.creator_membership_id",
                "analysis_requests.id",
            ],
            name="fk_job_same_request_owner",
        ),
        sa.CheckConstraint(
            "status IN ('queued', 'running', 'cancel_requested', 'cancelled', "
            "'failed', 'expired', 'uncertain')",
            name="ck_analysis_job_status",
        ),
        sa.CheckConstraint("revision >= 1", name="ck_analysis_job_revision"),
        sa.CheckConstraint(
            "deadline_at > created_at AND deadline_at <= created_at + interval '300 seconds'",
            name="ck_analysis_job_deadline",
        ),
        sa.CheckConstraint(
            "(lease_token IS NULL) = (lease_expires_at IS NULL)",
            name="ck_analysis_job_lease_pair",
        ),
        sa.CheckConstraint(
            "lease_expires_at IS NULL OR "
            "(lease_expires_at > created_at AND lease_expires_at <= deadline_at)",
            name="ck_analysis_job_lease_window",
        ),
        sa.CheckConstraint(
            "finished_at IS NULL OR finished_at >= created_at",
            name="ck_analysis_job_finish_time",
        ),
        sa.CheckConstraint(
            "(reason IS NULL) = (finished_at IS NULL)", name="ck_analysis_job_reason_pair"
        ),
        sa.CheckConstraint(
            "(status = 'queued' AND lease_token IS NULL AND finished_at IS NULL "
            "AND reason IS NULL) OR "
            "(status IN ('running', 'cancel_requested') AND lease_token IS NOT NULL "
            "AND finished_at IS NULL AND reason IS NULL) OR "
            "(status = 'cancelled' AND finished_at IS NOT NULL AND reason = 'owner_cancelled') OR "
            "(status = 'failed' AND lease_token IS NOT NULL AND finished_at IS NOT NULL "
            "AND reason = 'worker_failure') OR "
            "(status = 'expired' AND lease_token IS NULL AND finished_at IS NOT NULL "
            "AND reason = 'job_deadline') OR "
            "(status = 'uncertain' AND lease_token IS NOT NULL AND finished_at IS NOT NULL "
            "AND reason = 'lease_expired')",
            name="ck_analysis_job_state",
        ),
    )
    op.execute("ALTER TABLE analysis_jobs ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE analysis_jobs FORCE ROW LEVEL SECURITY")
    predicate = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
        " AND creator_membership_id = "
        "NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid"
    )
    op.execute(
        f"CREATE POLICY analysis_job_owner_isolation ON analysis_jobs "
        f"USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute("""
        CREATE FUNCTION public.querypilot_analysis_job_guard() RETURNS trigger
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
                RAISE EXCEPTION 'analysis job revision must advance once'
                    USING ERRCODE = '42501';
            END IF;
            IF OLD.lease_token IS NOT NULL AND
               ROW(NEW.lease_token, NEW.lease_expires_at) IS DISTINCT FROM
               ROW(OLD.lease_token, OLD.lease_expires_at) THEN
                RAISE EXCEPTION 'analysis job lease cannot be replaced'
                    USING ERRCODE = '42501';
            END IF;
            IF OLD.status = 'queued' AND NEW.status <> 'running'
               AND NEW.lease_token IS NOT NULL THEN
                RAISE EXCEPTION 'analysis job lease requires a claim' USING ERRCODE = '42501';
            END IF;
            IF NOT (
                (OLD.status = 'queued' AND NEW.status IN ('running', 'cancelled', 'expired')) OR
                (OLD.status = 'running'
                    AND NEW.status IN ('cancel_requested', 'failed', 'uncertain')) OR
                (OLD.status = 'cancel_requested'
                    AND NEW.status IN ('cancelled', 'failed', 'uncertain'))
            ) THEN
                RAISE EXCEPTION 'analysis job transition is forbidden' USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END;
        $$
    """)
    op.execute("""
        CREATE TRIGGER analysis_jobs_state_guard BEFORE INSERT OR UPDATE ON analysis_jobs
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_analysis_job_guard()
    """)
    op.execute("""
        CREATE TRIGGER analysis_jobs_remove_guard BEFORE DELETE OR TRUNCATE ON analysis_jobs
        FOR EACH STATEMENT EXECUTE FUNCTION public.querypilot_analysis_job_guard()
    """)


def downgrade() -> None:
    op.drop_table("analysis_jobs")
    op.execute("DROP FUNCTION public.querypilot_analysis_job_guard()")
    op.drop_constraint("uq_request_owner_id", "analysis_requests", type_="unique")
