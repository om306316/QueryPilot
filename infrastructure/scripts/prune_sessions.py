"""Bounded control-plane maintenance; never run using a customer-source connection."""

import argparse
import asyncio
import json

from sqlalchemy.ext.asyncio import async_sessionmaker

from backend.app.core.config import get_settings
from backend.app.core.database import create_database
from backend.app.models.system import utcnow
from backend.app.services.session_retention import prune_expired_sessions


async def run(batch_size: int, max_batches: int) -> None:
    engine = create_database(get_settings())
    sessions = async_sessionmaker(engine)
    removed = 0
    cutoff = utcnow()
    try:
        for _ in range(max_batches):
            async with sessions.begin() as session:
                count = await prune_expired_sessions(session, cutoff=cutoff, batch_size=batch_size)
            removed += count
            if count < batch_size:
                break
        print(json.dumps({"expired_session_families_removed": removed}))
    finally:
        await engine.dispose()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--batch-size", type=int, choices=range(1, 1001), metavar="1..1000", default=250
    )
    parser.add_argument(
        "--max-batches", type=int, choices=range(1, 101), metavar="1..100", default=10
    )
    args = parser.parse_args()
    asyncio.run(run(args.batch_size, args.max_batches))


if __name__ == "__main__":
    main()
