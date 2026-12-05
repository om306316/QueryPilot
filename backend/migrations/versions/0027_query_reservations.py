"""Immutable bounded per-statement query reservations, not issued effects."""

import sqlalchemy as sa
from alembic import op

revision = "0027_query_reservations"
down_revision = "0026_source_row_mapping"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "query_reservations",
        sa.Column("id", sa.Uuid(), primary_key=True),
        *(
            sa.Column(name, sa.Uuid(), nullable=False)
            for name in (
                "organization_id",
                "creator_membership_id",
                "job_id",
                "lease_token",
                "plan_id",
                "source_id",
                "mapping_id",
            )
        ),
        sa.Column("statement_index", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("plan_id", "statement_index", name="uq_query_reservation_statement"),
        sa.UniqueConstraint(
            "organization_id", "creator_membership_id", "id", name="uq_query_reservation_owner"
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "creator_membership_id", "job_id", "lease_token"],
            [
                "analysis_jobs.organization_id",
                "analysis_jobs.creator_membership_id",
                "analysis_jobs.id",
                "analysis_jobs.lease_token",
            ],
            name="fk_query_reservation_lease",
        ),
        sa.ForeignKeyConstraint(
            ["organization_id", "source_id", "mapping_id"],
            [
                "source_row_mappings.organization_id",
                "source_row_mappings.source_id",
                "source_row_mappings.id",
            ],
            name="fk_query_reservation_mapping",
        ),
        sa.ForeignKeyConstraint(["plan_id"], ["metric_plan_records.id"]),
        sa.CheckConstraint(
            "statement_index BETWEEN 0 AND 5", name="ck_query_reservation_statement"
        ),
        sa.CheckConstraint(
            "expires_at > created_at AND expires_at <= created_at + interval '10 seconds'",
            name="ck_query_reservation_window",
        ),
    )
    op.execute("ALTER TABLE query_reservations ENABLE ROW LEVEL SECURITY")
    op.execute("ALTER TABLE query_reservations FORCE ROW LEVEL SECURITY")
    predicate = """
        organization_id = NULLIF(current_setting('querypilot.organization_id', true), '')::uuid
        AND creator_membership_id =
            NULLIF(current_setting('querypilot.question_owner_id', true), '')::uuid
    """
    op.execute(
        f"CREATE POLICY query_reservation_owner ON query_reservations "
        f"USING ({predicate}) WITH CHECK ({predicate})"
    )
    op.execute("""
        CREATE TRIGGER query_reservation_immutable BEFORE UPDATE OR DELETE OR TRUNCATE
        ON query_reservations FOR EACH STATEMENT
        EXECUTE FUNCTION public.querypilot_source_mapping_immutable()
    """)
    op.execute("""
        CREATE FUNCTION public.querypilot_query_reservation_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1 FROM public.metric_plan_records p
                JOIN public.analysis_jobs j ON j.id=p.job_id AND j.organization_id=p.organization_id
                  AND j.creator_membership_id=p.creator_membership_id
                  AND j.lease_token=p.lease_token
                JOIN public.memberships member ON member.id=p.creator_membership_id
                  AND member.organization_id=p.organization_id
                JOIN public.users actor ON actor.id=member.user_id
                JOIN public.data_sources source ON source.id=p.source_id
                  AND source.organization_id=p.organization_id
                JOIN public.source_catalog_heads head ON head.source_id=p.source_id
                  AND head.organization_id=p.organization_id
                  AND head.version_id=p.catalog_version_id
                JOIN public.source_grants g ON g.id=p.source_grant_id
                  AND g.source_id=p.source_id AND g.organization_id=p.organization_id
                  AND g.membership_id=p.creator_membership_id
                JOIN public.source_column_policies cp ON cp.id=p.column_policy_id
                  AND cp.source_id=p.source_id AND cp.organization_id=p.organization_id
                  AND cp.membership_id=p.creator_membership_id
                JOIN public.source_grants metadata_grant
                  ON metadata_grant.organization_id=p.organization_id
                  AND metadata_grant.source_id=p.source_id
                  AND metadata_grant.membership_id=p.creator_membership_id
                  AND metadata_grant.scope='catalog.read'
                JOIN public.source_column_policies metadata_policy
                  ON metadata_policy.organization_id=p.organization_id
                  AND metadata_policy.source_id=p.source_id
                  AND metadata_policy.membership_id=p.creator_membership_id
                  AND metadata_policy.scope='catalog.read'
                JOIN public.metric_versions m ON m.id=p.metric_version_id
                  AND m.source_id=p.source_id AND m.organization_id=p.organization_id
                JOIN public.metric_approvals a ON a.id=p.approval_id
                  AND a.version_id=m.id AND a.organization_id=p.organization_id
                  AND a.source_id=p.source_id
                JOIN public.source_row_mappings mapping ON mapping.id=NEW.mapping_id
                  AND mapping.organization_id=p.organization_id AND mapping.source_id=p.source_id
                  AND mapping.catalog_version_id=p.catalog_version_id
                  AND mapping.credential_version_id=p.credential_version_id
                WHERE p.id=NEW.plan_id AND p.job_id=NEW.job_id AND p.lease_token=NEW.lease_token
                  AND p.organization_id=NEW.organization_id AND p.source_id=NEW.source_id
                  AND p.creator_membership_id=NEW.creator_membership_id
                  AND p.expires_at>clock_timestamp()
                  AND j.status='running' AND j.lease_expires_at>clock_timestamp()
                  AND j.deadline_at>clock_timestamp()
                  AND member.enabled AND member.role!='VIEWER' AND actor.enabled
                  AND member.revision=p.membership_revision AND actor.auth_revision=p.user_revision
                  AND source.revoked_at IS NULL
                  AND source.current_credential_id=p.credential_version_id
                  AND source.revision=g.source_revision
                  AND g.enabled AND g.scope='query.execute' AND g.revision=p.source_grant_revision
                  AND g.membership_revision=member.revision
                  AND cp.enabled AND cp.scope='query.execute'
                  AND cp.revision=p.column_policy_revision AND cp.eligibility_revision=g.revision
                  AND cp.catalog_version_id=p.catalog_version_id
                  AND metadata_grant.enabled
                  AND metadata_grant.membership_revision=member.revision
                  AND metadata_grant.source_revision=source.revision
                  AND metadata_policy.enabled
                  AND metadata_policy.eligibility_revision=metadata_grant.revision
                  AND metadata_policy.catalog_version_id=p.catalog_version_id
                  AND m.catalog_version_id=p.catalog_version_id
                  AND m.revision=(SELECT max(newer.revision) FROM public.metric_versions newer
                    WHERE newer.organization_id=m.organization_id AND newer.source_id=m.source_id
                      AND newer.metric_key=m.metric_key)
                  AND mapping.schema_name=(convert_from(m.payload,'UTF8')::jsonb
                    #>> '{relation,schema}')
                  AND mapping.table_name=(convert_from(m.payload,'UTF8')::jsonb
                    #>> '{relation,table}')
                  AND NOT EXISTS (SELECT 1 FROM public.source_row_mapping_revocations revoked
                    WHERE revoked.id=mapping.id AND revoked.organization_id=mapping.organization_id)
                  AND NEW.created_at<=clock_timestamp()
                  AND NEW.created_at>clock_timestamp()-interval '10 seconds'
                  AND NEW.expires_at>clock_timestamp()
                  AND NEW.expires_at<=least(p.expires_at,j.lease_expires_at,j.deadline_at)
            ) THEN
                RAISE EXCEPTION 'query reservation requires current plan and mapping'
                    USING ERRCODE='42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER query_reservation_guard BEFORE INSERT ON query_reservations
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_query_reservation_guard()
    """)


def downgrade() -> None:
    op.drop_table("query_reservations")
    op.execute("DROP FUNCTION public.querypilot_query_reservation_guard()")
