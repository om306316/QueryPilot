import hashlib
from dataclasses import dataclass, field
from datetime import datetime
from typing import Literal
from uuid import UUID, uuid4

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models import MetricModelConsent, ModelProfile, ModelQuestionConsent
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import Role, TenantAccess, VerifiedIdentity
from backend.app.security.model_policy import (
    ModelPolicyAction,
    ModelPolicyConflict,
    ModelPolicyUnavailable,
    ProviderProfile,
)
from backend.app.security.semantic_metrics import MetricDraft, encode_metric
from backend.app.security.source_policy import SourceScope
from backend.app.services.analysis_jobs import (
    database_clock,
    load_owned_request,
    require_current_request,
)
from backend.app.services.analysis_questions import load_question_owner
from backend.app.services.column_policy import ColumnPolicyState, load_visible_catalog
from backend.app.services.model_policy import load_question_consent
from backend.app.services.semantic_metrics import ApprovedMetric, load_approved_metric
from backend.app.services.source_grants import SourceAccessFence, authorize_source_in_transaction


@dataclass(frozen=True)
class MetricConsentReceipt:
    id: UUID
    request_id: UUID
    profile_id: UUID
    source_id: UUID
    metric_version_id: UUID
    catalog_version_id: UUID
    content_sha256: str
    expires_at: datetime
    scope: Literal["single_metric_definition_only"] = "single_metric_definition_only"


@dataclass(frozen=True)
class ConsentedMetric:
    receipt: MetricConsentReceipt
    definition: MetricDraft = field(repr=False)
    profile: ProviderProfile = field(repr=False)
    status: Literal["requires_dispatch_gates"] = "requires_dispatch_gates"


def _receipt(row: MetricModelConsent) -> MetricConsentReceipt:
    return MetricConsentReceipt(
        row.id,
        row.request_id,
        row.profile_id,
        row.source_id,
        row.metric_version_id,
        row.catalog_version_id,
        row.content_sha256,
        row.expires_at,
    )


async def _current(
    session: AsyncSession,
    identity: VerifiedIdentity,
    request_id: UUID,
    source_id: UUID,
    key: str,
    expected_metric_version_id: UUID,
) -> tuple[
    TenantAccess,
    ModelQuestionConsent,
    ModelProfile,
    ProviderProfile,
    SourceAccessFence,
    ColumnPolicyState,
    ApprovedMetric,
    str,
]:
    access = await load_question_owner(session, identity)
    if access.role != Role.ADMIN:
        raise ModelPolicyUnavailable()
    require_current_request(await load_owned_request(session, access, request_id), access, identity)
    consent, profile, descriptor = await load_question_consent(session, access, request_id)
    access, fence = await authorize_source_in_transaction(
        session,
        identity,
        source_id,
        SourceScope.CATALOG_READ,
    )
    catalog, metadata, policy = await load_visible_catalog(session, access, fence)
    metric = await load_approved_metric(session, access, source_id, key, catalog, metadata)
    if metric.version.id != expected_metric_version_id:
        raise ModelPolicyUnavailable()
    digest = hashlib.sha256(encode_metric(metric.definition)).hexdigest()
    return access, consent, profile, descriptor, fence, policy, metric, digest


async def load_metric_model_consent(
    session: AsyncSession,
    identity: VerifiedIdentity,
    request_id: UUID,
    *,
    expected_consent_id: UUID | None = None,
) -> tuple[MetricModelConsent, MetricDraft, ProviderProfile]:
    """Caller owns the transaction and must commit its audit before releasing metadata."""
    if not session.in_transaction():
        raise RuntimeError("Metric consent requires an explicit transaction")
    access = await load_question_owner(session, identity)
    row = await session.scalar(
        select(MetricModelConsent).where(
            MetricModelConsent.organization_id == access.organization_id,
            MetricModelConsent.creator_membership_id == access.membership_id,
            MetricModelConsent.request_id == request_id,
        )
    )
    if (
        row is None
        or row.expires_at <= await database_clock(session)
        or (expected_consent_id is not None and row.id != expected_consent_id)
    ):
        raise ModelPolicyUnavailable()
    _, question, profile, descriptor, fence, policy, metric, digest = await _current(
        session,
        identity,
        request_id,
        row.source_id,
        row.metric_key,
        row.metric_version_id,
    )
    if (
        row.question_consent_id != question.id
        or row.profile_id != profile.id
        or row.content_sha256 != digest
        or row.catalog_version_id != metric.version.catalog_version_id
        or row.source_grant_id != fence.grant.id
        or row.source_grant_revision != fence.grant.revision
        or row.column_policy_id != policy.id
        or row.column_policy_revision != policy.revision
        or row.expires_at > min(question.expires_at, profile.expires_at)
        or row.expires_at <= await database_clock(session)
    ):
        raise ModelPolicyUnavailable()
    return row, metric.definition, descriptor


class MetricModelConsentService:
    """Admin-owner consent for one definition; never constructs a model client or dispatcher."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def consent(
        self,
        identity: VerifiedIdentity,
        request_id: UUID,
        source_id: UUID,
        key: str,
        *,
        expected_metric_version_id: UUID,
    ) -> MetricConsentReceipt:
        async with self._sessions.begin() as session:
            access, question, profile, _, fence, policy, metric, digest = await _current(
                session,
                identity,
                request_id,
                source_id,
                key,
                expected_metric_version_id,
            )
            existing = await session.scalar(
                select(MetricModelConsent).where(
                    MetricModelConsent.organization_id == access.organization_id,
                    MetricModelConsent.creator_membership_id == access.membership_id,
                    MetricModelConsent.request_id == request_id,
                )
            )
            now = await database_clock(session)
            if min(question.expires_at, profile.expires_at) <= now:
                raise ModelPolicyUnavailable()
            if existing is not None:
                if (
                    existing.metric_version_id != metric.version.id
                    or existing.source_id != source_id
                    or existing.profile_id != profile.id
                    or existing.question_consent_id != question.id
                    or existing.catalog_version_id != metric.version.catalog_version_id
                    or existing.content_sha256 != digest
                    or existing.source_grant_id != fence.grant.id
                    or existing.source_grant_revision != fence.grant.revision
                    or existing.column_policy_id != policy.id
                    or existing.column_policy_revision != policy.revision
                    or existing.expires_at <= now
                ):
                    raise ModelPolicyConflict()
                return _receipt(existing)
            row = MetricModelConsent(
                id=uuid4(),
                organization_id=access.organization_id,
                creator_membership_id=access.membership_id,
                request_id=request_id,
                question_consent_id=question.id,
                profile_id=profile.id,
                source_id=source_id,
                catalog_version_id=metric.version.catalog_version_id,
                metric_version_id=metric.version.id,
                metric_key=key,
                content_sha256=digest,
                source_grant_id=fence.grant.id,
                source_grant_revision=fence.grant.revision,
                column_policy_id=policy.id,
                column_policy_revision=policy.revision,
                created_at=now,
                expires_at=min(question.expires_at, profile.expires_at),
            )
            session.add(row)
            await session.flush()
            await AuditRepository(session, access).record(
                ModelPolicyAction.METRIC_CONSENTED,
                "allowed",
                row.id,
            )
            return _receipt(row)

    async def resolve(
        self,
        identity: VerifiedIdentity,
        request_id: UUID,
    ) -> ConsentedMetric:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            row, definition, descriptor = await load_metric_model_consent(
                session,
                identity,
                request_id,
            )
            await AuditRepository(session, access).record(
                ModelPolicyAction.METRIC_RESOLVED,
                "allowed",
                row.id,
            )
            return ConsentedMetric(_receipt(row), definition, descriptor)
