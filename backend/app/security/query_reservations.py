from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID

from backend.app.security.authorization import AccessDenied


class QueryReservationAction(StrEnum):
    RESERVED = "source.query.reserved"


class QueryReservationUnavailable(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Query reservation is unavailable.")


class QueryReservationConflict(Exception):
    def __init__(self) -> None:
        super().__init__("Query statement is already reserved.")


@dataclass(frozen=True)
class QueryReservationReceipt:
    id: UUID
    plan_id: UUID
    mapping_id: UUID
    statement_index: int
    created_at: datetime
    expires_at: datetime
    status: Literal["requires_estimate_and_issuance"] = "requires_estimate_and_issuance"
