from datetime import datetime

from sqlalchemy import delete, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.authentication import AuthSession


async def prune_expired_sessions(
    session: AsyncSession, *, cutoff: datetime, batch_size: int = 250
) -> int:
    if not 1 <= batch_size <= 1000:
        raise ValueError("Session retention batch size must be between 1 and 1000")
    if cutoff.tzinfo is None or cutoff.utcoffset() is None:
        raise ValueError("Session retention requires an aware cutoff")
    if not session.in_transaction() or session.get_bind().dialect.name != "postgresql":
        raise RuntimeError("Session retention requires an explicit PostgreSQL transaction")
    await session.execute(text("SET LOCAL statement_timeout = '30s'"))
    expired = list(
        await session.scalars(
            select(AuthSession.id)
            .where(AuthSession.expires_at <= cutoff)
            .order_by(AuthSession.expires_at, AuthSession.id)
            .limit(batch_size)
            .with_for_update(skip_locked=True)
        )
    )
    if expired:
        await session.execute(delete(AuthSession).where(AuthSession.id.in_(expired)))
    return len(expired)
