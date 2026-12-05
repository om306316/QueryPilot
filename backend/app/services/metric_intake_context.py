import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from ai_engine.analytics.calendar import complete_calendar_months
from ai_engine.intake.contracts import IntakeInput, MetricDefinition
from backend.app.models import MetricVersion
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease, JobStatus, StaleJobLease
from backend.app.security.authorization import AccessDenied, VerifiedIdentity
from backend.app.security.model_policy import ModelPolicyAction, ModelPolicyUnavailable
from backend.app.security.semantic_metrics import MetricDraft, SumFormula
from backend.app.services.analysis_jobs import (
    database_clock,
    load_owned_job,
    load_owned_request,
    require_current_request,
)
from backend.app.services.analysis_questions import QuestionReader, load_question_owner
from backend.app.services.metric_model_consent import load_metric_model_consent


class MetricIntakeUnsupported(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Monetary intake requires an explicitly currency-bound sum metric.")


def monetary_vocabulary(definition: MetricDraft, revision: int) -> MetricDefinition:
    if not isinstance(definition.formula, SumFormula):
        raise MetricIntakeUnsupported()
    return MetricDefinition(
        id=definition.key,
        revision=revision,
        description=definition.description,
        currency=definition.formula.currency,
        dimensions=tuple(dimension.name for dimension in definition.dimensions),
    )


@dataclass(frozen=True)
class MetricIntakeContext:
    metric_consent_id: UUID
    source_id: UUID
    catalog_version_id: UUID
    metric_version_id: UUID
    content_sha256: str
    expires_at: datetime
    item: IntakeInput = field(repr=False)
    status: Literal["requires_current_dispatch_gates"] = "requires_current_dispatch_gates"

    def model_payload_json(self) -> str:
        # Clock and timezone are local planning inputs, not separately consented egress.
        return json.dumps(
            {
                "question": self.item.question,
                "metrics": [metric.model_dump(mode="json") for metric in self.item.metrics],
            },
            ensure_ascii=False,
            separators=(",", ":"),
        )


@dataclass(frozen=True)
class _Binding:
    consent_id: UUID
    source_id: UUID
    catalog_id: UUID
    version_id: UUID
    digest: str
    expires_at: datetime
    question_id: UUID
    vocabulary: MetricDefinition = field(repr=False)


class MetricIntakeContextBuilder:
    """Internal scoped input only; not a dispatch or query execution capability."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        questions: QuestionReader,
    ) -> None:
        self._sessions, self._questions = sessions, questions

    async def _binding(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        consent_id: UUID,
    ) -> _Binding:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            request = await load_owned_request(session, access, lease.job_id)
            require_current_request(request, access, identity)
            job = await load_owned_job(session, access, lease.job_id)
            now = await database_clock(session)
            if (
                job.status != JobStatus.RUNNING
                or job.lease_token != lease.token
                or job.lease_expires_at is None
                or min(job.lease_expires_at, job.deadline_at, lease.expires_at) <= now
            ):
                raise StaleJobLease()
            consent, definition, _ = await load_metric_model_consent(
                session,
                identity,
                job.id,
                expected_consent_id=consent_id,
            )
            revision = await session.scalar(
                select(MetricVersion.revision).where(
                    MetricVersion.id == consent.metric_version_id,
                    MetricVersion.organization_id == access.organization_id,
                    MetricVersion.source_id == consent.source_id,
                )
            )
            if revision is None:
                raise ModelPolicyUnavailable()
            vocabulary = monetary_vocabulary(definition, revision)
            await AuditRepository(session, access).record(
                ModelPolicyAction.METRIC_RESOLVED,
                "allowed",
                consent.id,
            )
            return _Binding(
                consent.id,
                consent.source_id,
                consent.catalog_version_id,
                consent.metric_version_id,
                consent.content_sha256,
                min(consent.expires_at, job.lease_expires_at, job.deadline_at, lease.expires_at),
                request.question_id,
                vocabulary,
            )

    async def build(
        self,
        identity: VerifiedIdentity,
        lease: JobLease,
        *,
        metric_consent_id: UUID,
        reference_clock: datetime,
        timezone: str,
    ) -> MetricIntakeContext:
        if not isinstance(metric_consent_id, UUID):
            raise ModelPolicyUnavailable()
        complete_calendar_months(reference_clock=reference_clock, timezone=timezone, count=1)
        binding = await self._binding(identity, lease, metric_consent_id)
        question = await self._questions.read(identity, binding.question_id)
        item = IntakeInput(
            question=question.question,
            metrics=(binding.vocabulary,),
            reference_clock=reference_clock,
            timezone=timezone,
        )
        current = await self._binding(identity, lease, metric_consent_id)
        if current != binding:
            raise ModelPolicyUnavailable()
        return MetricIntakeContext(
            binding.consent_id,
            binding.source_id,
            binding.catalog_id,
            binding.version_id,
            binding.digest,
            binding.expires_at,
            item,
        )
