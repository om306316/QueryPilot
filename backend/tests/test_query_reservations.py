import asyncio
from datetime import UTC, datetime
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import pytest

from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import VerifiedIdentity
from backend.app.security.query_reservations import QueryReservationUnavailable
from backend.app.services.query_reservations import QueryReservationWriter


@pytest.mark.parametrize("index", [True, -1, 6, 0.0, "0"])
def test_invalid_statement_index_rejects_before_plan_or_mapping_decryption(index):
    plans, mappings = MagicMock(), MagicMock()
    plans.read, mappings.resolve = AsyncMock(), AsyncMock()
    writer = QueryReservationWriter(MagicMock(), plans, mappings)
    with pytest.raises(QueryReservationUnavailable):
        asyncio.run(
            writer.reserve(
                VerifiedIdentity(uuid4(), uuid4()),
                JobLease(uuid4(), uuid4(), datetime(2026, 1, 1, tzinfo=UTC)),
                uuid4(),
                index,
            )
        )
    plans.read.assert_not_awaited()
    mappings.resolve.assert_not_awaited()
