import asyncio
from dataclasses import dataclass, field
from datetime import datetime
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.connectors.credentials import (
    CredentialContext,
    CredentialDecryptor,
    CredentialEnvelope,
    CredentialProtectionError,
)
from backend.app.connectors.network import configured_endpoint
from backend.app.connectors.postgres_row_scope import SourceRowScope
from backend.app.models import (
    CredentialVersion,
    DataSource,
    SourceSelectCredentialResolution,
    SourceSelectIssuedEffect,
)
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import (
    Permission,
    TenantAccess,
    VerifiedIdentity,
    require_permission,
)
from backend.app.security.source_probe_effects import SourceProbeAction, SourceProbeUnavailable
from backend.app.security.source_probe_observations import SourceProbeObservationContext
from backend.app.services.analysis_jobs import database_clock
from backend.app.services.metric_plan_records import MetricPlanReader
from backend.app.services.query_reservations import mapped_statement_admission
from backend.app.services.source_credentials import PostgresCredentials
from backend.app.services.source_probe_costs import SourceProbeCostReader
from backend.app.services.source_row_mapping import SourceMappingReader
from backend.app.services.source_select_effects import current_cost_authorization


class SourceSelectCredentialAlreadyResolved(Exception):
    def __init__(self) -> None:
        super().__init__("Source SELECT credential was already resolved.")


@dataclass(frozen=True)
class ResolvedSourceSelectCredential:
    select_id: UUID
    credential_version_id: UUID
    expires_at: datetime
    host: str
    port: int
    database_name: str
    credentials: PostgresCredentials = field(repr=False)
    row_scope: SourceRowScope = field(repr=False)


async def current_select_effect(
    session: AsyncSession,
    identity: VerifiedIdentity,
    lease: JobLease,
    select_id: UUID,
    costs: SourceProbeCostReader,
) -> tuple[TenantAccess, SourceProbeObservationContext, SourceSelectIssuedEffect]:
    access, context, cost = await current_cost_authorization(
        session, identity, lease, select_id, costs
    )
    effect = await session.scalar(
        select(SourceSelectIssuedEffect)
        .where(
            SourceSelectIssuedEffect.id == select_id,
            SourceSelectIssuedEffect.organization_id == access.organization_id,
            SourceSelectIssuedEffect.creator_membership_id == access.membership_id,
        )
        .execution_options(populate_existing=True)
    )
    now = await database_clock(session)
    if effect is None or effect.kind != "select" or effect.expires_at <= now:
        raise SourceProbeUnavailable()
    if (
        effect.job_id,
        effect.lease_token,
        effect.plan_id,
        effect.source_id,
        effect.mapping_id,
        effect.credential_version_id,
        effect.catalog_version_id,
        effect.statement_index,
        effect.sql_sha256,
        effect.explain_sha256,
        effect.envelope_sha256,
        effect.mode,
    ) != (
        cost.job_id,
        cost.lease_token,
        cost.plan_id,
        cost.source_id,
        cost.mapping_id,
        cost.credential_version_id,
        cost.catalog_version_id,
        cost.statement_index,
        cost.sql_sha256,
        cost.explain_sha256,
        cost.envelope_sha256,
        cost.mode,
    ) or effect.expires_at > cost.expires_at:
        raise SourceProbeUnavailable()
    if effect.mode == "explicit_review":
        require_permission(access, Permission.MANAGE_SOURCES)
    return access, context, effect


class SourceSelectCredentialResolver:
    """One-time SELECT credential capability; no connection or query dispatch."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        costs: SourceProbeCostReader,
        plans: MetricPlanReader,
        mappings: SourceMappingReader,
        decryptor: CredentialDecryptor,
        *,
        allowed_endpoints: frozenset[tuple[str, int]],
    ) -> None:
        self._sessions, self._costs, self._plans, self._mappings = sessions, costs, plans, mappings
        self._decryptor, self._allowed_endpoints = decryptor, allowed_endpoints

    async def _selection(
        self, session: AsyncSession, identity: VerifiedIdentity, lease: JobLease, select_id: UUID
    ) -> tuple[TenantAccess, SourceProbeObservationContext, SourceSelectIssuedEffect, DataSource]:
        access, context, effect = await current_select_effect(
            session, identity, lease, select_id, self._costs
        )
        if (
            await session.scalar(
                select(SourceSelectCredentialResolution.id).where(
                    SourceSelectCredentialResolution.id == select_id,
                    SourceSelectCredentialResolution.organization_id == access.organization_id,
                    SourceSelectCredentialResolution.creator_membership_id == access.membership_id,
                )
            )
            is not None
        ):
            raise SourceSelectCredentialAlreadyResolved()
        source = await session.scalar(
            select(DataSource)
            .where(
                DataSource.id == effect.source_id,
                DataSource.organization_id == access.organization_id,
                DataSource.current_credential_id == effect.credential_version_id,
                DataSource.revoked_at.is_(None),
                DataSource.dialect == "postgresql",
            )
            .execution_options(populate_existing=True)
        )
        if source is None:
            raise SourceProbeUnavailable()
        configured_endpoint(source.host, source.port, allowed_endpoints=self._allowed_endpoints)
        return access, context, effect, source

    async def resolve(
        self, identity: VerifiedIdentity, lease: JobLease, select_id: UUID
    ) -> ResolvedSourceSelectCredential:
        async with self._sessions.begin() as session:
            _, context, effect, source = await self._selection(session, identity, lease, select_id)
            pins = (
                context,
                effect.row_limit,
                effect.explain_sha256,
                effect.envelope_sha256,
                effect.mode,
                effect.expires_at,
                source.host,
                source.port,
                source.database_name,
            )
        _, row_limit, explain_hash, _, mode, deadline, host, port, db = pins
        policy = self._costs._policy
        observed = await self._costs.read(identity, lease, select_id)
        if (
            mode not in ("within_estimate", "explicit_review")
            or observed.assessment.explain_sha256 != explain_hash
            or (mode == "within_estimate" and observed.status != "requires_select_issuance")
            or (mode == "explicit_review" and observed.status != "requires_explicit_cost_approval")
        ):
            raise SourceProbeUnavailable()
        payload = await self._plans.read(identity, lease)
        index = context.statement_index
        if (
            index >= len(payload.queries)
            or payload.source_id != context.source_id
            or payload.column_policy.catalog_version_id != context.catalog_version_id
            or payload.source_fence.credential_version_id != context.credential_version_id
        ):
            raise SourceProbeUnavailable()
        scope = await self._mappings.resolve(
            identity,
            context.source_id,
            context.mapping_id,
            expected_catalog_version_id=context.catalog_version_id,
            expected_credential_version_id=context.credential_version_id,
        )
        admission, _ = mapped_statement_admission(payload.queries[index], scope)
        if admission.sql_sha256 != context.sql_sha256 or admission.row_limit != row_limit:
            raise SourceProbeUnavailable()
        async with self._sessions.begin() as session:
            access, current, effect, source = await self._selection(
                session, identity, lease, select_id
            )
            if (
                pins
                != (
                    current,
                    effect.row_limit,
                    effect.explain_sha256,
                    effect.envelope_sha256,
                    effect.mode,
                    effect.expires_at,
                    source.host,
                    source.port,
                    source.database_name,
                )
                or self._costs._policy != policy
            ):
                raise SourceProbeUnavailable()
            credential = await session.scalar(
                select(CredentialVersion).where(
                    CredentialVersion.id == context.credential_version_id,
                    CredentialVersion.organization_id == access.organization_id,
                    CredentialVersion.source_id == context.source_id,
                )
            )
            if credential is None:
                raise SourceProbeUnavailable()
            envelope = CredentialEnvelope(
                credential.key_id,
                credential.wrapped_key,
                credential.nonce,
                credential.ciphertext,
                credential.envelope_version,
            )
            remaining = (deadline - await database_clock(session)).total_seconds()
            if remaining < 0.05:
                raise SourceProbeUnavailable()
        try:
            async with asyncio.timeout(min(5, remaining)):
                plaintext = await self._decryptor.decrypt(
                    envelope,
                    CredentialContext(
                        context.organization_id, context.source_id, context.credential_version_id
                    ),
                )
        except TimeoutError:
            raise CredentialProtectionError() from None
        credentials = PostgresCredentials.from_plaintext(plaintext)
        if credentials.username.get_secret_value() != scope.reader_role:
            raise CredentialProtectionError()
        async with self._sessions.begin() as session:
            access, current, effect, source = await self._selection(
                session, identity, lease, select_id
            )
            if self._costs._policy != policy or pins != (
                current,
                effect.row_limit,
                effect.explain_sha256,
                effect.envelope_sha256,
                effect.mode,
                effect.expires_at,
                source.host,
                source.port,
                source.database_name,
            ):
                raise SourceProbeUnavailable()
            now = await database_clock(session)
            if (deadline - now).total_seconds() < 0.05:
                raise SourceProbeUnavailable()
            session.add(
                SourceSelectCredentialResolution(
                    id=select_id,
                    organization_id=access.organization_id,
                    creator_membership_id=access.membership_id,
                    job_id=effect.job_id,
                    lease_token=effect.lease_token,
                    plan_id=effect.plan_id,
                    source_id=effect.source_id,
                    mapping_id=effect.mapping_id,
                    credential_version_id=effect.credential_version_id,
                    catalog_version_id=effect.catalog_version_id,
                    statement_index=index,
                    row_limit=row_limit,
                    sql_sha256=admission.sql_sha256,
                    explain_sha256=effect.explain_sha256,
                    envelope_sha256=effect.envelope_sha256,
                    mode=effect.mode,
                    kind="select",
                    created_at=now,
                    expires_at=deadline,
                )
            )
            await session.flush()
            await AuditRepository(session, access).record(
                SourceProbeAction.SELECT_CREDENTIAL_RESOLVED, "allowed", select_id
            )
            return ResolvedSourceSelectCredential(
                select_id,
                context.credential_version_id,
                deadline,
                host,
                port,
                db,
                credentials,
                scope,
            )
