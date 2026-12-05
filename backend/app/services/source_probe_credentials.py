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
    MetricPlanRecord,
    QueryReservation,
    SourceProbeCredentialResolution,
    SourceProbeIssuedEffect,
)
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import TenantAccess, VerifiedIdentity
from backend.app.security.source_probe_effects import (
    SourceProbeAction,
    SourceProbeCredentialAlreadyResolved,
    SourceProbeUnavailable,
)
from backend.app.services.analysis_jobs import database_clock
from backend.app.services.metric_plan_records import MetricPlanReader
from backend.app.services.query_reservations import require_mapped_statement
from backend.app.services.source_credentials import PostgresCredentials
from backend.app.services.source_probe_effects import _current_reservation
from backend.app.services.source_row_mapping import SourceMappingReader


@dataclass(frozen=True)
class ResolvedSourceProbeCredential:
    probe_id: UUID
    credential_version_id: UUID
    expires_at: datetime
    host: str
    port: int
    database_name: str
    credentials: PostgresCredentials = field(repr=False)
    row_scope: SourceRowScope = field(repr=False)


async def _current_issued_probe(
    session: AsyncSession,
    identity: VerifiedIdentity,
    lease: JobLease,
    probe_id: UUID,
) -> tuple[TenantAccess, QueryReservation, MetricPlanRecord, SourceProbeIssuedEffect]:
    access, now, reservation, plan = await _current_reservation(session, identity, lease, probe_id)
    probe = await session.scalar(
        select(SourceProbeIssuedEffect)
        .where(
            SourceProbeIssuedEffect.id == probe_id,
            SourceProbeIssuedEffect.organization_id == access.organization_id,
            SourceProbeIssuedEffect.creator_membership_id == access.membership_id,
        )
        .execution_options(populate_existing=True)
    )
    if (
        probe is None
        or probe.expires_at <= now
        or probe.kind != "plain_explain"
        or probe.job_id != reservation.job_id
        or probe.lease_token != reservation.lease_token
        or probe.plan_id != reservation.plan_id
        or probe.source_id != reservation.source_id
        or probe.mapping_id != reservation.mapping_id
        or probe.statement_index != reservation.statement_index
    ):
        raise SourceProbeUnavailable()
    return access, reservation, plan, probe


async def _current_probe(
    session: AsyncSession,
    identity: VerifiedIdentity,
    lease: JobLease,
    probe_id: UUID,
) -> tuple[TenantAccess, QueryReservation, MetricPlanRecord, SourceProbeIssuedEffect]:
    access, reservation, plan, probe = await _current_issued_probe(
        session, identity, lease, probe_id
    )
    if (
        await session.scalar(
            select(SourceProbeCredentialResolution.id).where(
                SourceProbeCredentialResolution.id == probe_id,
                SourceProbeCredentialResolution.organization_id == access.organization_id,
                SourceProbeCredentialResolution.creator_membership_id == access.membership_id,
            )
        )
        is not None
    ):
        raise SourceProbeCredentialAlreadyResolved()
    return access, reservation, plan, probe


class SourceProbeCredentialResolver:
    """One-time ephemeral secret release; never connect or authorize SELECT."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        plans: MetricPlanReader,
        mappings: SourceMappingReader,
        decryptor: CredentialDecryptor,
        *,
        allowed_endpoints: frozenset[tuple[str, int]],
    ) -> None:
        self._sessions, self._plans, self._mappings = sessions, plans, mappings
        self._decryptor, self._allowed_endpoints = decryptor, allowed_endpoints

    async def _source(
        self, session: AsyncSession, access: TenantAccess, plan: MetricPlanRecord
    ) -> DataSource:
        source = await session.scalar(
            select(DataSource)
            .where(
                DataSource.id == plan.source_id,
                DataSource.organization_id == access.organization_id,
                DataSource.current_credential_id == plan.credential_version_id,
                DataSource.revoked_at.is_(None),
                DataSource.dialect == "postgresql",
            )
            .execution_options(populate_existing=True)
        )
        if source is None:
            raise SourceProbeUnavailable()
        configured_endpoint(source.host, source.port, allowed_endpoints=self._allowed_endpoints)
        return source

    async def resolve(
        self, identity: VerifiedIdentity, lease: JobLease, probe_id: UUID
    ) -> ResolvedSourceProbeCredential:
        async with self._sessions.begin() as session:
            access, reservation, plan, probe = await _current_probe(
                session, identity, lease, probe_id
            )
            source = await self._source(session, access, plan)
            selection = (
                plan.id,
                plan.source_id,
                plan.catalog_version_id,
                plan.credential_version_id,
                reservation.mapping_id,
                reservation.statement_index,
                probe.expires_at,
                source.host,
                source.port,
                source.database_name,
            )
        (
            plan_id,
            source_id,
            catalog_id,
            credential_id,
            mapping_id,
            index,
            deadline,
            host,
            port,
            db,
        ) = selection
        payload = await self._plans.read(identity, lease)
        if (
            index >= len(payload.queries)
            or payload.source_id != source_id
            or payload.column_policy.catalog_version_id != catalog_id
            or payload.source_fence.credential_version_id != credential_id
        ):
            raise SourceProbeUnavailable()
        scope = await self._mappings.resolve(
            identity,
            source_id,
            mapping_id,
            expected_catalog_version_id=catalog_id,
            expected_credential_version_id=credential_id,
        )
        require_mapped_statement(payload.queries[index], scope)
        async with self._sessions.begin() as session:
            access, reservation, plan, probe = await _current_probe(
                session, identity, lease, probe_id
            )
            source = await self._source(session, access, plan)
            if selection != (
                plan.id,
                plan.source_id,
                plan.catalog_version_id,
                plan.credential_version_id,
                reservation.mapping_id,
                reservation.statement_index,
                probe.expires_at,
                source.host,
                source.port,
                source.database_name,
            ):
                raise SourceProbeUnavailable()
            credential = await session.scalar(
                select(CredentialVersion).where(
                    CredentialVersion.id == credential_id,
                    CredentialVersion.organization_id == access.organization_id,
                    CredentialVersion.source_id == source_id,
                )
            )
            if credential is None:
                raise SourceProbeUnavailable()
            try:
                async with asyncio.timeout(5):
                    plaintext = await self._decryptor.decrypt(
                        CredentialEnvelope(
                            credential.key_id,
                            credential.wrapped_key,
                            credential.nonce,
                            credential.ciphertext,
                            credential.envelope_version,
                        ),
                        CredentialContext(access.organization_id, source_id, credential_id),
                    )
            except TimeoutError:
                raise CredentialProtectionError() from None
            credentials = PostgresCredentials.from_plaintext(plaintext)
            if credentials.username.get_secret_value() != scope.reader_role:
                raise CredentialProtectionError()
            access, reservation, plan, probe = await _current_probe(
                session, identity, lease, probe_id
            )
            source = await self._source(session, access, plan)
            if (source.host, source.port, source.database_name) != (host, port, db):
                raise SourceProbeUnavailable()
            now = await database_clock(session)
            if (deadline - now).total_seconds() < 0.05:
                raise SourceProbeUnavailable()
            session.add(
                SourceProbeCredentialResolution(
                    id=probe_id,
                    organization_id=access.organization_id,
                    creator_membership_id=access.membership_id,
                    job_id=reservation.job_id,
                    lease_token=reservation.lease_token,
                    plan_id=plan_id,
                    source_id=source_id,
                    mapping_id=mapping_id,
                    credential_version_id=credential_id,
                    statement_index=index,
                    created_at=now,
                    expires_at=deadline,
                    kind="plain_explain",
                )
            )
            await session.flush()
            await AuditRepository(session, access).record(
                SourceProbeAction.CREDENTIAL_RESOLVED, "allowed", probe_id
            )
            return ResolvedSourceProbeCredential(
                probe_id, credential_id, deadline, host, port, db, credentials, scope
            )
