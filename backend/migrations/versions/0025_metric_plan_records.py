"""Immutable protected SQL staging without query execution authority."""

import sqlalchemy as sa
from alembic import op

revision = "0025_metric_plan_records"
down_revision = "0024_metric_model_keys"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "metric_plan_records",
        sa.Column("id", sa.Uuid(), primary_key=True),
        *(
            sa.Column(name, sa.Uuid(), nullable=False)
            for name in (
                "organization_id",
                "creator_membership_id",
                "job_id",
                "lease_token",
                "source_id",
                "metric_version_id",
                "catalog_version_id",
            )
        ),
        sa.Column("approval_id", sa.Uuid(), sa.ForeignKey("metric_approvals.id"), nullable=False),
        sa.Column(
            "credential_version_id",
            sa.Uuid(),
            sa.ForeignKey("credential_versions.id"),
            nullable=False,
        ),
        sa.Column("source_grant_id", sa.Uuid(), sa.ForeignKey("source_grants.id"), nullable=False),
        sa.Column(
            "column_policy_id",
            sa.Uuid(),
            sa.ForeignKey("source_column_policies.id"),
            nullable=False,
        ),
        *(
            sa.Column(name, sa.Integer(), nullable=False)
            for name in (
                "user_revision",
                "membership_revision",
                "source_grant_revision",
                "column_policy_revision",
            )
        ),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("key_id", sa.String(255), nullable=False),
        sa.Column("envelope_version", sa.Integer(), nullable=False),
        *(
            sa.Column(name, sa.LargeBinary(), nullable=False)
            for name in (
                "wrapped_key",
                "nonce",
                "ciphertext",
            )
        ),
        sa.UniqueConstraint("job_id", name="uq_metric_plan_job"),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "job_id", "lease_token"],
            [
                "analysis_jobs.organization_id",
                "analysis_jobs.creator_membership_id",
                "analysis_jobs.id",
                "analysis_jobs.lease_token",
            ],
            name="fk_metric_plan_job_lease",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "metric_version_id"],
            ["metric_versions.organization_id", "metric_versions.source_id", "metric_versions.id"],
            name="fk_metric_plan_version",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "catalog_version_id"],
            ["schema_versions.organization_id", "schema_versions.source_id", "schema_versions.id"],
            name="fk_metric_plan_catalog",
        ),
        sa.CheckConstraint(
            "user_revision >= 1 AND membership_revision >= 1 "
            "AND source_grant_revision >= 1 AND column_policy_revision >= 1",
            name="ck_metric_plan_revisions",
        ),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '30 seconds'",
            name="ck_metric_plan_window",
        ),
        sa.CheckConstraint("envelope_version = 1", name="ck_metric_plan_envelope"),
        sa.CheckConstraint("octet_length(nonce) = 12", name="ck_metric_plan_nonce"),
        sa.CheckConstraint(
            "octet_length(ciphertext) BETWEEN 17 AND 16400", name="ck_metric_plan_ciphertext"
        ),
        sa.CheckConstraint(
            "octet_length(wrapped_key) BETWEEN 1 AND 16384", name="ck_metric_plan_wrapped_key"
        ),
    )
    op.execute("ALTER TABLE metric_plan_records ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE metric_plan_records FORCE ROW LEVEL SECURITY")
    predicate = (
        "organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid"
        " AND creator_membership_id = "
        "NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid"
    )
    op.execute(
        f"CREATE POLICY metric_plan_owner_isolation ON metric_plan_records "
        f"USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute("""
        CREATE FUNCTION public.querypilot_metric_plan_immutable() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            RAISE EXCEPTION 'metric plans are immutable' USING ERRCODE = '42501';
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER metric_plan_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON metric_plan_records FOR EACH STATEMENT
        EXECUTE FUNCTION public.querypilot_metric_plan_immutable()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_metric_plan_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            PERFORM 1 FROM public.analysis_jobs j
            JOIN public.analysis_requests request ON request.id = j.id
              AND request.organization_id = j.organization_id
              AND request.creator_membership_id = j.creator_membership_id
            JOIN public.memberships owner ON owner.id = j.creator_membership_id
              AND owner.organization_id = j.organization_id
            JOIN public.users actor ON actor.id = owner.user_id
            WHERE j.id = NEW.job_id AND j.organization_id = NEW.organization_id
              AND j.creator_membership_id = NEW.creator_membership_id
              AND j.status = 'running' AND j.lease_token = NEW.lease_token
              AND NEW.created_at <= clock_timestamp()
              AND NEW.expires_at > clock_timestamp()
              AND NEW.expires_at <= LEAST(j.lease_expires_at, j.deadline_at)
              AND owner.enabled AND owner.role <> 'VIEWER' AND actor.enabled
              AND request.membership_revision = owner.revision
              AND request.user_revision = actor.auth_revision
              AND NEW.membership_revision = owner.revision
              AND NEW.user_revision = actor.auth_revision
            FOR UPDATE OF j;
            IF NOT FOUND THEN
                RAISE EXCEPTION 'metric plan requires a current owned running lease'
                    USING ERRCODE = '42501';
            END IF;
            IF NOT EXISTS (
                SELECT 1 FROM public.metric_versions v
                JOIN public.metric_approvals a ON a.version_id = v.id
                  AND a.organization_id = v.organization_id AND a.source_id = v.source_id
                JOIN public.metric_model_consents consent ON consent.request_id = NEW.job_id
                  AND consent.organization_id = NEW.organization_id
                  AND consent.creator_membership_id = NEW.creator_membership_id
                  AND consent.source_id = v.source_id AND consent.metric_version_id = v.id
                JOIN public.intake_checkpoints outcome ON outcome.job_id = NEW.job_id
                  AND outcome.organization_id = NEW.organization_id
                  AND outcome.creator_membership_id = NEW.creator_membership_id
                  AND outcome.lease_token = NEW.lease_token AND outcome.status = 'candidate'
                JOIN public.source_catalog_heads h ON h.organization_id = v.organization_id
                  AND h.source_id = v.source_id AND h.version_id = v.catalog_version_id
                JOIN public.schema_versions catalog ON catalog.id = h.version_id
                  AND catalog.organization_id = h.organization_id
                  AND catalog.source_id = h.source_id
                JOIN public.data_sources source ON source.id = v.source_id
                  AND source.organization_id = v.organization_id
                JOIN public.source_grants g ON g.id = NEW.source_grant_id
                  AND g.source_id = source.id AND g.organization_id = source.organization_id
                  AND g.membership_id = NEW.creator_membership_id
                JOIN public.source_column_policies cp ON cp.id = NEW.column_policy_id
                  AND cp.organization_id = g.organization_id AND cp.source_id = g.source_id
                  AND cp.membership_id = g.membership_id AND cp.scope = g.scope
                WHERE v.id = NEW.metric_version_id AND v.organization_id = NEW.organization_id
                  AND v.source_id = NEW.source_id AND a.id = NEW.approval_id
                  AND catalog.id = NEW.catalog_version_id
                  AND source.revoked_at IS NULL AND source.revision = catalog.source_revision
                  AND source.current_credential_id = catalog.credential_version_id
                  AND source.current_credential_id = NEW.credential_version_id
                  AND g.enabled AND g.scope = 'query.execute'
                  AND g.revision = NEW.source_grant_revision
                  AND g.membership_revision = NEW.membership_revision
                  AND g.source_revision = source.revision
                  AND cp.enabled AND cp.revision = NEW.column_policy_revision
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
                RAISE EXCEPTION 'metric plan requires exact current query metadata'
                    USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER metric_plan_guard BEFORE INSERT ON metric_plan_records
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_metric_plan_guard()
    """)


def downgrade() -> None:
    op.drop_table("metric_plan_records")
    op.execute("DROP FUNCTION public.querypilot_metric_plan_guard()")
    op.execute("DROP FUNCTION public.querypilot_metric_plan_immutable()")
