"""Freeze credential-bearing source targets and advance source authority once."""

from alembic import op

revision = "0020_source_targets"
down_revision = "0019_intake_stop"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute("""
        CREATE FUNCTION public.querypilot_source_target_guard() RETURNS trigger
        LANGUAGE plpgsql SET search_path = pg_catalog AS $$
        BEGIN
            IF ROW(NEW.id, NEW.organization_id, NEW.creator_membership_id, NEW.created_at,
                   NEW.dialect, NEW.host, NEW.port, NEW.database_name) IS DISTINCT FROM
               ROW(OLD.id, OLD.organization_id, OLD.creator_membership_id, OLD.created_at,
                   OLD.dialect, OLD.host, OLD.port, OLD.database_name) THEN
                RAISE EXCEPTION 'data source target is immutable' USING ERRCODE = '42501';
            END IF;
            IF NEW.revision <> OLD.revision + 1 THEN
                RAISE EXCEPTION 'data source revision must advance once' USING ERRCODE = '42501';
            END IF;
            IF OLD.revoked_at IS NOT NULL THEN
                RAISE EXCEPTION 'data source revocation is irreversible' USING ERRCODE = '42501';
            END IF;
            RETURN NEW;
        END; $$
    """)
    op.execute("""
        CREATE TRIGGER data_sources_target_guard BEFORE UPDATE ON data_sources
        FOR EACH ROW EXECUTE FUNCTION public.querypilot_source_target_guard()
    """)


def downgrade() -> None:
    op.execute("DROP TRIGGER data_sources_target_guard ON data_sources")
    op.execute("DROP FUNCTION public.querypilot_source_target_guard()")
