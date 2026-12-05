import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.connectors.credentials import CredentialEnvelope
from backend.app.models import MetricPlanRecord, MetricVersion
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease, JobStatus, StaleJobLease
from backend.app.security.authorization import TenantAccess, VerifiedIdentity
from backend.app.security.metric_plan_records import (
    MetricPlanAction,
    MetricPlanAlreadyStored,
    MetricPlanUnavailable,
)
from backend.app.security.source_policy import SourceScope
from backend.app.services.analysis_jobs import (
    database_clock,
    load_owned_job,
    load_owned_request,
    require_current_request,
)
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.candidate_metric_plans import CandidateMetricPlanner
from backend.app.services.column_policy import load_visible_catalog
from backend.app.services.metric_plan_payloads import (
    MetricPlanContext,
    MetricPlanDecryptor,
    MetricPlanEncryptor,
    MetricPlanPayload,
    MetricPlanProtectionError,
)
from backend.app.services.semantic_metrics import load_approved_metric
from backend.app.services.source_grants import authorize_source_in_transaction


@dataclass(frozen=True)
class MetricPlanReceipt:
    id: UUID
    created_at: datetime
    expires_at: datetime


def _context(row: MetricPlanRecord) -> MetricPlanContext:
    return MetricPlanContext(
        row.organization_id,
        row.creator_membership_id,
        row.job_id,
        row.lease_token,
        row.id,
        row.source_id,
        row.metric_version_id,
        row.catalog_version_id,
        row.created_at,
        row.expires_at,
    )


async def _live_job(
    session: AsyncSession, identity: VerifiedIdentity, lease: JobLease
) -> tuple[TenantAccess, datetime, datetime]:
    access = await load_question_owner(session, identity)
    job = await load_owned_job(session, access, lease.job_id)
    require_current_request(await load_owned_request(session, access, job.id), access, identity)
    now = await database_clock(session)
    if (
        job.status != JobStatus.RUNNING
        or job.lease_token != lease.token
        or job.lease_expires_at is None
        or min(job.lease_expires_at, job.deadline_at, lease.expires_at) <= now
    ):
        raise StaleJobLease()
    return access, now, min(job.lease_expires_at, job.deadline_at, lease.expires_at)


async def _current_pins(
    session: AsyncSession, identity: VerifiedIdentity, row: MetricPlanRecord
) -> None:
    access, fence = await authorize_source_in_transaction(
        session, identity, row.source_id, SourceScope.QUERY_EXECUTE
    )
    catalog, _, policy = await load_visible_catalog(
        session, access, fence, scope=SourceScope.QUERY_EXECUTE
    )
    if (
        fence.user_revision != row.user_revision
        or fence.grant.membership_revision != row.membership_revision
        or fence.grant.id != row.source_grant_id
        or fence.grant.revision != row.source_grant_revision
        or fence.credential_version_id != row.credential_version_id
        or policy.id != row.column_policy_id
        or policy.revision != row.column_policy_revision
        or catalog.id != row.catalog_version_id
    ):
        raise MetricPlanUnavailable()
    access, metadata_fence = await authorize_source_in_transaction(
        session, identity, row.source_id, SourceScope.CATALOG_READ
    )
    metadata_catalog, metadata, _ = await load_visible_catalog(session, access, metadata_fence)
    key = await session.scalar(
        select(MetricVersion.metric_key).where(
            MetricVersion.id == row.metric_version_id,
            MetricVersion.organization_id == access.organization_id,
            MetricVersion.source_id == row.source_id,
        )
    )
    if key is None:
        raise MetricPlanUnavailable()
    approved = await load_approved_metric(
        session, access, row.source_id, key, metadata_catalog, metadata
    )
    if (
        approved.version.id != row.metric_version_id
        or approved.approval_id != row.approval_id
        or approved.version.catalog_version_id != row.catalog_version_id
    ):
        raise MetricPlanUnavailable()


class MetricPlanWriter:
    """Wrap-only immutable staging from the owned candidate, never caller-supplied SQL."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        planner: CandidateMetricPlanner,
        encryptor: MetricPlanEncryptor,
    ) -> None:
        self._sessions, self._planner, self._encryptor = sessions, planner, encryptor

    async def create(self, identity: VerifiedIdentity, lease: JobLease) -> MetricPlanReceipt:
        plan = await self._planner.plan(identity, lease)
        payload = MetricPlanPayload.from_plan(plan)
        async with self._sessions.begin() as session:
            access, now, deadline = await _live_job(session, identity, lease)
            if (
                await session.scalar(
                    select(MetricPlanRecord.id).where(
                        MetricPlanRecord.job_id == lease.job_id,
                        MetricPlanRecord.organization_id == access.organization_id,
                        MetricPlanRecord.creator_membership_id == access.membership_id,
                    )
                )
                is not None
            ):
                raise MetricPlanAlreadyStored()
            row = MetricPlanRecord(
                id=uuid4(),
                organization_id=access.organization_id,
                creator_membership_id=access.membership_id,
                job_id=lease.job_id,
                lease_token=lease.token,
                source_id=plan.source_id,
                metric_version_id=plan.metric_version_id,
                catalog_version_id=plan.column_policy.catalog_version_id,
                approval_id=plan.approval_id,
                credential_version_id=plan.source_fence.credential_version_id,
                source_grant_id=plan.source_fence.grant.id,
                column_policy_id=plan.column_policy.id,
                user_revision=plan.source_fence.user_revision,
                membership_revision=plan.source_fence.grant.membership_revision,
                source_grant_revision=plan.source_fence.grant.revision,
                column_policy_revision=plan.column_policy.revision,
                created_at=now,
                expires_at=min(deadline, now + timedelta(seconds=30)),
            )
            await _current_pins(session, identity, row)
            try:
                async with asyncio.timeout(5):
                    envelope = await self._encryptor.encrypt(payload, _context(row))
            except TimeoutError:
                raise MetricPlanProtectionError() from None
            row.key_id, row.envelope_version = envelope.key_id, envelope.version
            row.wrapped_key, row.nonce, row.ciphertext = (
                envelope.wrapped_key,
                envelope.nonce,
                envelope.ciphertext,
            )
            session.add(row)
            await session.flush()
            await AuditRepository(session, access).record(
                MetricPlanAction.STORED, "allowed", row.id
            )
            return MetricPlanReceipt(row.id, row.created_at, row.expires_at)


class MetricPlanReader:
    """Current owner/lease/source gates before unwrap and exact fresh plan comparison."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        planner: CandidateMetricPlanner,
        decryptor: MetricPlanDecryptor,
    ) -> None:
        self._sessions, self._planner, self._decryptor = sessions, planner, decryptor

    async def read(self, identity: VerifiedIdentity, lease: JobLease) -> MetricPlanPayload:
        async with self._sessions.begin() as session:
            access, now, _ = await _live_job(session, identity, lease)
            row = await session.scalar(
                select(MetricPlanRecord).where(
                    MetricPlanRecord.job_id == lease.job_id,
                    MetricPlanRecord.organization_id == access.organization_id,
                    MetricPlanRecord.creator_membership_id == access.membership_id,
                    MetricPlanRecord.lease_token == lease.token,
                )
            )
            if row is None or row.expires_at <= now:
                raise MetricPlanUnavailable()
            await _current_pins(session, identity, row)
            envelope = CredentialEnvelope(
                row.key_id, row.wrapped_key, row.nonce, row.ciphertext, row.envelope_version
            )
            try:
                async with asyncio.timeout(5):
                    payload = await self._decryptor.decrypt(envelope, _context(row))
            except TimeoutError:
                raise MetricPlanProtectionError() from None
            if (
                payload.approval_id != row.approval_id
                or payload.source_fence.user_revision != row.user_revision
                or payload.source_fence.grant.membership_revision != row.membership_revision
                or payload.source_fence.grant.id != row.source_grant_id
                or payload.source_fence.grant.revision != row.source_grant_revision
                or payload.source_fence.credential_version_id != row.credential_version_id
                or payload.column_policy.id != row.column_policy_id
                or payload.column_policy.revision != row.column_policy_revision
            ):
                raise MetricPlanProtectionError()
            _, now, _ = await _live_job(session, identity, lease)
            if row.expires_at <= now:
                raise MetricPlanUnavailable()
            receipt = MetricPlanReceipt(row.id, row.created_at, row.expires_at)
            await AuditRepository(session, access).record(MetricPlanAction.READ, "allowed", row.id)
        if not payload.matches_current_plan(await self._planner.plan(identity, lease)):
            raise MetricPlanUnavailable()
        async with self._sessions.begin() as session:
            access, now, _ = await _live_job(session, identity, lease)
            if receipt.expires_at <= now:
                raise MetricPlanUnavailable()
            current = await session.scalar(
                select(MetricPlanRecord).where(
                    MetricPlanRecord.id == receipt.id,
                    MetricPlanRecord.organization_id == access.organization_id,
                    MetricPlanRecord.creator_membership_id == access.membership_id,
                    MetricPlanRecord.lease_token == lease.token,
                )
            )
            if current is None:
                raise MetricPlanUnavailable()
            await _current_pins(session, identity, current)
        return payload
