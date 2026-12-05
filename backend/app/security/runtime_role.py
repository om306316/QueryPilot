from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncEngine


async def require_restricted_auth_role(engine: AsyncEngine) -> None:
    async with engine.connect() as connection:
        unsafe = await connection.scalar(
            text(
                """
                SELECT EXISTS (
                    SELECT 1 FROM pg_roles WHERE rolname = current_user
                    AND (rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb)
                ) OR EXISTS (
                    SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
                    WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p')
                    AND pg_has_role(current_user, c.relowner, 'MEMBER')
                )
                """
            )
        )
    if unsafe is not False:
        raise RuntimeError("Authentication requires a non-owner, non-privileged database role")


async def require_metadata_only_catalog_role(engine: AsyncEngine) -> None:
    await require_restricted_auth_role(engine)
    async with engine.connect() as connection:
        secret_access = await connection.scalar(
            text(
                """
                SELECT EXISTS (
                    SELECT 1 FROM unnest(ARRAY[
                        'key_id', 'wrapped_key', 'nonce', 'ciphertext', 'envelope_version'
                    ]) AS secret(column_name)
                    WHERE has_column_privilege(
                        current_user, 'public.credential_versions', secret.column_name, 'SELECT'
                    )
                )
                """
            )
        )
    if secret_access is not False:
        raise RuntimeError("Catalog metadata delivery cannot use a source ciphertext reader")
