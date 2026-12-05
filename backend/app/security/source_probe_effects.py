from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID

from backend.app.security.authorization import AccessDenied


class SourceProbeAction(StrEnum):
    ISSUED = "source.probe.issued"
    CREDENTIAL_RESOLVED = "source.probe.credential_resolved"
    ESTIMATE_STAGED = "source.probe.estimate_staged"
    ESTIMATE_READ = "source.probe.estimate_read"
    DRIVER_OBSERVED = "source.probe.driver_observed"
    COST_ASSESSED = "source.probe.cost_assessed"
    COST_AUTHORIZED = "source.probe.cost_authorized"
    SELECT_ISSUED = "source.select.issued"
    SELECT_CREDENTIAL_RESOLVED = "source.select.credential_resolved"
    RESULT_STAGED = "source.select.result_staged"


class SourceProbeUnavailable(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Source probe effect is unavailable.")


class SourceProbeConflict(Exception):
    def __init__(self) -> None:
        super().__init__("Source probe effect is already issued.")


class SourceProbeCredentialAlreadyResolved(Exception):
    def __init__(self) -> None:
        super().__init__("Source probe credential was already resolved.")


@dataclass(frozen=True)
class SourceProbeReceipt:
    id: UUID
    plan_id: UUID
    mapping_id: UUID
    statement_index: int
    created_at: datetime
    expires_at: datetime
    kind: Literal["plain_explain"] = "plain_explain"
    status: Literal["issued_unknown"] = "issued_unknown"
