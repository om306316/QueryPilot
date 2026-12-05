import asyncio
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from uuid import UUID

import psycopg
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.connectors.postgres_query_reader import probe_postgres_scoped_statement
from backend.app.connectors.postgres_transport import (
    SourceTransportUnavailable,
    postgres_source_transport,
)
from backend.app.models import (
    SourceProbeCredentialResolution,
    SourceProbeDriverObservation,
    SourceProbeEstimateRecord,
)
from backend.app.repositories.audit import AuditRepository
from backend.app.security.analysis_jobs import JobLease
from backend.app.security.authorization import VerifiedIdentity
from backend.app.security.source_probe_effects import SourceProbeAction, SourceProbeUnavailable
from backend.app.services.analysis_jobs import database_clock
from backend.app.services.query_reservations import mapped_statement_admission
from backend.app.services.source_probe_credentials import (
    ResolvedSourceProbeCredential,
    SourceProbeCredentialResolver,
    _current_issued_probe,
)
from backend.app.services.source_probe_estimates import (
    SourceProbeEstimateAlreadyStored,
    SourceProbeEstimateWriter,
)

_Pins = tuple[UUID, UUID, UUID, UUID, UUID, int, datetime]


class SourceProbeAttemptUnknown(Exception):
    def __init__(self) -> None:
        super().__init__("Source probe attempt has no durable verified observation.")


@dataclass(frozen=True)
class SourceProbeDriverReceipt:
    id: UUID
    created_at: datetime
    status: str = "requires_cost_and_select_gates"


class SourceProbeDriver:
    """One-time trusted plain EXPLAIN; no public registration or analytical SELECT."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        credentials: SourceProbeCredentialResolver,
        estimates: SourceProbeEstimateWriter,
        *,
        allowed_endpoints: frozenset[tuple[str, int]],
        trusted_ca: Path,
    ) -> None:
        if not trusted_ca.is_absolute():
            raise SourceTransportUnavailable()
        self._sessions, self._credentials, self._estimates = sessions, credentials, estimates
        self._allowed_endpoints, self._trusted_ca = allowed_endpoints, trusted_ca

    async def _current(
        self, identity: VerifiedIdentity, lease: JobLease, credential: ResolvedSourceProbeCredential
    ) -> tuple[_Pins, datetime]:
        async with self._sessions.begin() as session:
            access, reservation, plan, probe = await _current_issued_probe(
                session, identity, lease, credential.probe_id
            )
            source = await self._credentials._source(session, access, plan)
            resolved = await session.scalar(
                select(SourceProbeCredentialResolution.id).where(
                    SourceProbeCredentialResolution.id == probe.id,
                    SourceProbeCredentialResolution.organization_id == access.organization_id,
                    SourceProbeCredentialResolution.creator_membership_id == access.membership_id,
                    SourceProbeCredentialResolution.credential_version_id
                    == plan.credential_version_id,
                    SourceProbeCredentialResolution.expires_at == credential.expires_at,
                )
            )
            if (
                resolved is None
                or plan.credential_version_id != credential.credential_version_id
                or probe.expires_at != credential.expires_at
                or (source.host, source.port, source.database_name)
                != (credential.host, credential.port, credential.database_name)
            ):
                raise SourceProbeUnavailable()
            now = await database_clock(session)
            if credential.expires_at <= now:
                raise SourceProbeUnavailable()
            return (
                (
                    plan.id,
                    plan.source_id,
                    plan.catalog_version_id,
                    plan.credential_version_id,
                    reservation.mapping_id,
                    reservation.statement_index,
                    probe.expires_at,
                ),
                now,
            )

    async def run(
        self, identity: VerifiedIdentity, lease: JobLease, probe_id: UUID
    ) -> SourceProbeDriverReceipt:
        credential = await self._credentials.resolve(identity, lease, probe_id)
        pins, now = await self._current(identity, lease, credential)
        plan_id, source_id, catalog_id, credential_id, mapping_id, index, deadline = pins
        remaining = (deadline - now).total_seconds()
        if remaining <= 0:
            raise SourceProbeUnavailable()
        try:
            async with asyncio.timeout(remaining):
                payload = await self._credentials._plans.read(identity, lease)
                if (
                    index >= len(payload.queries)
                    or payload.source_id != source_id
                    or payload.column_policy.catalog_version_id != catalog_id
                    or payload.source_fence.credential_version_id != credential_id
                ):
                    raise SourceProbeUnavailable()
                scope = await self._credentials._mappings.resolve(
                    identity,
                    source_id,
                    mapping_id,
                    expected_catalog_version_id=catalog_id,
                    expected_credential_version_id=credential_id,
                )
                if scope != credential.row_scope:
                    raise SourceProbeUnavailable()
                statement = payload.queries[index]
                admission, relation = mapped_statement_admission(statement, scope)
                if (await self._current(identity, lease, credential))[0] != pins:
                    raise SourceProbeUnavailable()
                async with self._sessions.begin() as session:
                    access, _, _, _ = await _current_issued_probe(
                        session, identity, lease, probe_id
                    )
                    if (
                        await session.scalar(
                            select(SourceProbeEstimateRecord.id).where(
                                SourceProbeEstimateRecord.id == probe_id,
                                SourceProbeEstimateRecord.organization_id == access.organization_id,
                                SourceProbeEstimateRecord.creator_membership_id
                                == access.membership_id,
                            )
                        )
                        is not None
                    ):
                        raise SourceProbeEstimateAlreadyStored()

                async def before_connect() -> None:
                    if (await self._current(identity, lease, credential))[0] != pins:
                        raise SourceProbeUnavailable()

                async with postgres_source_transport(
                    credential.host,
                    credential.port,
                    allowed_endpoints=self._allowed_endpoints,
                    database=credential.database_name,
                    username=credential.credentials.username,
                    password=credential.credentials.password,
                    trusted_ca=self._trusted_ca,
                    before_connect=before_connect,
                ) as connection:
                    if (await self._current(identity, lease, credential))[0] != pins:
                        raise SourceProbeUnavailable()
                    assessment = await probe_postgres_scoped_statement(
                        connection, admission, relation, scope, policy=self._estimates._policy
                    )
                await self._estimates.create(identity, lease, probe_id, assessment)
                if (await self._current(identity, lease, credential))[0] != pins:
                    raise SourceProbeUnavailable()
                async with self._sessions.begin() as session:
                    access, _, _, _ = await _current_issued_probe(
                        session, identity, lease, probe_id
                    )
                    created = await database_clock(session)
                    session.add(
                        SourceProbeDriverObservation(
                            id=probe_id,
                            organization_id=access.organization_id,
                            creator_membership_id=access.membership_id,
                            job_id=lease.job_id,
                            lease_token=lease.token,
                            plan_id=plan_id,
                            source_id=source_id,
                            mapping_id=mapping_id,
                            credential_version_id=credential_id,
                            catalog_version_id=catalog_id,
                            statement_index=index,
                            sql_sha256=statement.sql_sha256,
                            created_at=created,
                            expires_at=deadline,
                            kind="plain_explain",
                        )
                    )
                    await session.flush()
                    await AuditRepository(session, access).record(
                        SourceProbeAction.DRIVER_OBSERVED, "allowed", probe_id
                    )
                return SourceProbeDriverReceipt(probe_id, created)
        except (SourceTransportUnavailable, psycopg.Error, TimeoutError):
            raise SourceProbeAttemptUnknown() from None
