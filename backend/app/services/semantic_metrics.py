import hashlib
import re
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID, uuid4

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models import MetricApproval, MetricVersion, SchemaVersion
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import (
    Permission,
    TenantAccess,
    VerifiedIdentity,
    require_permission,
)
from backend.app.security.catalog_columns import CatalogMetadata
from backend.app.security.semantic_metrics import (
    MAX_METRIC_VERSIONS,
    MAX_METRICS_PER_SOURCE,
    MetricDraft,
    MetricRejected,
    decode_metric,
    encode_metric,
    validate_metric,
)
from backend.app.security.source_policy import (
    SourceAction,
    SourceConflict,
    SourceScope,
    SourceUnavailable,
)
from backend.app.services.column_policy import load_visible_catalog
from backend.app.services.source_grants import authorize_source_in_transaction


@dataclass(frozen=True)
class MetricReceipt:
    id: UUID
    source_id: UUID
    catalog_version_id: UUID
    key: str
    revision: int
    created_at: datetime


@dataclass(frozen=True)
class ApprovedMetric:
    version: MetricReceipt
    approval_id: UUID
    definition: MetricDraft


def _receipt(version: MetricVersion) -> MetricReceipt:
    return MetricReceipt(
        version.id,
        version.source_id,
        version.catalog_version_id,
        version.metric_key,
        version.revision,
        version.created_at,
    )


def _key(value: str) -> None:
    if type(value) is not str or re.fullmatch(r"[a-z][a-z0-9_]{0,62}", value) is None:
        raise MetricRejected()


async def _latest(
    session: AsyncSession, organization_id: UUID, source_id: UUID, key: str
) -> MetricVersion | None:
    version: MetricVersion | None = await session.scalar(
        select(MetricVersion)
        .where(
            MetricVersion.organization_id == organization_id,
            MetricVersion.source_id == source_id,
            MetricVersion.metric_key == key,
        )
        .order_by(MetricVersion.revision.desc())
        .limit(1)
    )
    return version


def require_visible_metric(definition: MetricDraft, metadata: CatalogMetadata) -> None:
    try:
        validate_metric(definition, metadata)
    except MetricRejected:
        raise SourceUnavailable() from None


async def load_approved_metric(
    session: AsyncSession,
    access: TenantAccess,
    source_id: UUID,
    key: str,
    catalog: SchemaVersion,
    metadata: CatalogMetadata,
) -> ApprovedMetric:
    _key(key)
    row = (
        await session.execute(
            select(MetricVersion, MetricApproval)
            .join(
                MetricApproval,
                (MetricApproval.organization_id == MetricVersion.organization_id)
                & (MetricApproval.source_id == MetricVersion.source_id)
                & (MetricApproval.version_id == MetricVersion.id),
            )
            .where(
                MetricVersion.organization_id == access.organization_id,
                MetricVersion.source_id == source_id,
                MetricVersion.metric_key == key,
            )
            .order_by(MetricVersion.revision.desc())
            .limit(1)
        )
    ).one_or_none()
    if row is None or row[0].catalog_version_id != catalog.id:
        raise SourceUnavailable()
    version, approval = row
    definition = decode_metric(version.payload, version.content_sha256)
    if definition.key != version.metric_key:
        raise MetricRejected()
    require_visible_metric(definition, metadata)
    return ApprovedMetric(_receipt(version), approval.id, definition)


class SemanticMetricService:
    """Approved metadata only; never an SQL, row-access or model-egress capability."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def draft(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        definition: MetricDraft,
        *,
        expected_revision: int,
        expected_catalog_version_id: UUID,
    ) -> MetricReceipt:
        if type(expected_revision) is not int or not 0 <= expected_revision < MAX_METRIC_VERSIONS:
            raise SourceConflict()
        payload = encode_metric(definition)
        digest = hashlib.sha256(payload).hexdigest()
        definition = decode_metric(payload, digest)
        async with self._sessions.begin() as session:
            access, fence = await authorize_source_in_transaction(
                session, identity, source_id, SourceScope.CATALOG_READ
            )
            require_permission(access, Permission.MANAGE_SOURCES)
            catalog, metadata, _ = await load_visible_catalog(session, access, fence)
            if catalog.id != expected_catalog_version_id:
                raise SourceConflict()
            validate_metric(definition, metadata)
            previous = await _latest(session, access.organization_id, source_id, definition.key)
            if (previous.revision if previous is not None else 0) != expected_revision:
                raise SourceConflict()
            if previous is None:
                slot: int = (
                    await session.execute(
                        select(func.coalesce(func.max(MetricVersion.slot), 0)).where(
                            MetricVersion.organization_id == access.organization_id,
                            MetricVersion.source_id == source_id,
                        )
                    )
                ).scalar_one() + 1
                if slot > MAX_METRICS_PER_SOURCE:
                    raise SourceConflict()
            else:
                slot = previous.slot
            version = MetricVersion(
                id=uuid4(),
                organization_id=access.organization_id,
                source_id=source_id,
                catalog_version_id=catalog.id,
                creator_membership_id=access.membership_id,
                user_revision=identity.auth_revision,
                membership_revision=access.membership_revision,
                metric_key=definition.key,
                slot=slot,
                revision=expected_revision + 1,
                previous_revision=previous.revision if previous is not None else None,
                payload=payload,
                content_sha256=digest,
            )
            session.add(version)
            await session.flush()
            await AuditRepository(session, access).record(
                SourceAction.METRIC_DRAFTED, "allowed", version.id
            )
            return _receipt(version)

    async def approve(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        key: str,
        version_id: UUID,
        *,
        expected_revision: int,
        expected_catalog_version_id: UUID,
    ) -> ApprovedMetric:
        _key(key)
        if type(expected_revision) is not int or not 1 <= expected_revision <= MAX_METRIC_VERSIONS:
            raise SourceConflict()
        async with self._sessions.begin() as session:
            access, fence = await authorize_source_in_transaction(
                session, identity, source_id, SourceScope.CATALOG_READ
            )
            require_permission(access, Permission.MANAGE_SOURCES)
            catalog, metadata, _ = await load_visible_catalog(session, access, fence)
            version = await _latest(session, access.organization_id, source_id, key)
            if (
                version is None
                or version.id != version_id
                or version.revision != expected_revision
                or version.catalog_version_id != expected_catalog_version_id
                or catalog.id != expected_catalog_version_id
            ):
                raise SourceConflict()
            definition = decode_metric(version.payload, version.content_sha256)
            if definition.key != version.metric_key:
                raise MetricRejected()
            require_visible_metric(definition, metadata)
            approval = await session.scalar(
                select(MetricApproval).where(
                    MetricApproval.organization_id == access.organization_id,
                    MetricApproval.source_id == source_id,
                    MetricApproval.version_id == version.id,
                )
            )
            if approval is None:
                approval = MetricApproval(
                    id=uuid4(),
                    organization_id=access.organization_id,
                    source_id=source_id,
                    version_id=version.id,
                    creator_membership_id=access.membership_id,
                    user_revision=identity.auth_revision,
                    membership_revision=access.membership_revision,
                )
                session.add(approval)
                await session.flush()
                await AuditRepository(session, access).record(
                    SourceAction.METRIC_APPROVED, "allowed", approval.id
                )
            return ApprovedMetric(_receipt(version), approval.id, definition)

    async def read(self, identity: VerifiedIdentity, source_id: UUID, key: str) -> ApprovedMetric:
        _key(key)
        async with self._sessions.begin() as session:
            access, fence = await authorize_source_in_transaction(
                session, identity, source_id, SourceScope.CATALOG_READ
            )
            catalog, metadata, _ = await load_visible_catalog(session, access, fence)
            result = await load_approved_metric(session, access, source_id, key, catalog, metadata)
            await AuditRepository(session, access).record(
                SourceAction.METRIC_READ, "allowed", result.version.id
            )
            return result
