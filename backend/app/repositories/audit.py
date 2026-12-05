from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.app.models.tenancy import AuditEvent
from backend.app.security.analysis_jobs import JobAction
from backend.app.security.analysis_outcomes import OutcomeAction
from backend.app.security.analysis_questions import QuestionAction
from backend.app.security.authorization import Permission, TenantAccess, require_permission
from backend.app.security.key_policy import KeyAction
from backend.app.security.metric_plan_records import MetricPlanAction
from backend.app.security.model_attempts import ModelAttemptAction
from backend.app.security.model_credentials import ModelCredentialAction
from backend.app.security.model_effects import ModelEffectAction
from backend.app.security.model_policy import ModelPolicyAction
from backend.app.security.query_reservations import QueryReservationAction
from backend.app.security.source_policy import SourceAction
from backend.app.security.source_probe_effects import SourceProbeAction
from backend.app.security.source_row_mapping import SourceMappingAction


class AuditRepository:
    def __init__(self, session: AsyncSession, access: TenantAccess) -> None:
        self.session = session
        self.access = access

    async def record(
        self,
        action: Permission
        | KeyAction
        | SourceAction
        | QuestionAction
        | JobAction
        | OutcomeAction
        | ModelAttemptAction
        | ModelPolicyAction
        | ModelEffectAction
        | ModelCredentialAction
        | MetricPlanAction
        | SourceMappingAction
        | QueryReservationAction
        | SourceProbeAction,
        outcome: Literal["allowed", "denied"],
        resource_id: UUID | None = None,
    ) -> UUID:
        event = AuditEvent(
            organization_id=self.access.organization_id,
            actor_membership_id=self.access.membership_id,
            action=action.value,
            outcome=outcome,
            resource_id=resource_id,
        )
        self.session.add(event)
        await self.session.flush()
        return event.id

    async def recent(self, *, limit: int = 25) -> list[AuditEvent]:
        require_permission(self.access, Permission.READ_AUDIT)
        if not 1 <= limit <= 100:
            raise ValueError("Audit page limit must be between 1 and 100")
        result = await self.session.scalars(
            select(AuditEvent)
            .where(AuditEvent.organization_id == self.access.organization_id)
            .order_by(AuditEvent.created_at.desc(), AuditEvent.id.desc())
            .limit(limit)
        )
        return list(result)
