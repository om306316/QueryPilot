import asyncio
import json
from dataclasses import dataclass
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretBytes,
    SecretStr,
    StringConstraints,
    ValidationError,
    ValidationInfo,
    field_validator,
)
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.connectors.credentials import (
    CredentialContext,
    CredentialEncryptor,
    CredentialProtectionError,
)
from backend.app.connectors.network import configured_endpoint
from backend.app.models import CredentialVersion, DataSource
from backend.app.models.system import utcnow
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import Permission, VerifiedIdentity, require_permission
from backend.app.security.source_policy import SourceAction, SourceConflict, SourceUnavailable
from backend.app.security.tenant_scope import load_tenant_access, lock_tenant_organization


class PostgresCredentials(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    username: SecretStr = Field(min_length=1, max_length=63)
    password: SecretStr = Field(min_length=1, max_length=4096)

    @field_validator("username", "password")
    @classmethod
    def valid_secret(cls, value: SecretStr, info: ValidationInfo) -> SecretStr:
        raw = value.get_secret_value()
        try:
            encoded = raw.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("Credential encoding is invalid") from None
        if b"\x00" in encoded:
            raise ValueError("Credential contains an unsupported character")
        if info.field_name == "username" and len(encoded) > 63:
            raise ValueError("Credential identifier is too long")
        return value

    def plaintext(self) -> SecretBytes:
        return SecretBytes(
            json.dumps(
                {
                    "username": self.username.get_secret_value(),
                    "password": self.password.get_secret_value(),
                },
                ensure_ascii=False,
                separators=(",", ":"),
            ).encode("utf-8")
        )

    @classmethod
    def from_plaintext(cls, plaintext: SecretBytes) -> "PostgresCredentials":
        raw = plaintext.get_secret_value()
        if not 1 <= len(raw) <= 16_384:
            raise CredentialProtectionError()
        try:
            credentials = cls.model_validate_json(raw, strict=True)
        except ValidationError:
            raise CredentialProtectionError() from None
        if credentials.plaintext().get_secret_value() != raw:
            raise CredentialProtectionError()
        return credentials


class PostgresSourceRegistration(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=80)]
    host: str = Field(min_length=1, max_length=253)
    port: int = Field(default=5432, ge=1, le=65535, strict=True)
    database_name: str = Field(min_length=1, max_length=63)
    credentials: PostgresCredentials = Field(repr=False)

    @field_validator("database_name")
    @classmethod
    def valid_database(cls, value: str) -> str:
        try:
            encoded = value.encode("utf-8")
        except UnicodeEncodeError:
            raise ValueError("Database identifier is invalid") from None
        if len(encoded) > 63 or any(ord(char) < 32 or ord(char) == 127 for char in value):
            raise ValueError("Database identifier is invalid")
        return value


@dataclass(frozen=True)
class SourceSnapshot:
    id: UUID
    name: str
    dialect: Literal["postgresql"]
    revision: int
    credential_version_id: UUID
    created_at: datetime
    revoked_at: datetime | None
    connection_state: Literal["unverified"] = "unverified"


def _snapshot(source: DataSource) -> SourceSnapshot:
    if source.current_credential_id is None:
        raise SourceUnavailable()
    return SourceSnapshot(
        source.id,
        source.name,
        "postgresql",
        source.revision,
        source.current_credential_id,
        source.created_at,
        source.revoked_at,
    )


class SourceCredentialService:
    """Internal registration only; holds wrap capability, never unwrap or connection rights."""

    def __init__(
        self,
        sessions: async_sessionmaker[AsyncSession],
        encryptor: CredentialEncryptor,
        *,
        allowed_endpoints: frozenset[tuple[str, int]],
    ) -> None:
        self._sessions = sessions
        self._encryptor = encryptor
        self._allowed_endpoints = allowed_endpoints

    async def _version(
        self, source: DataSource, credentials: PostgresCredentials
    ) -> CredentialVersion:
        version_id = uuid4()
        try:
            async with asyncio.timeout(5):
                envelope = await self._encryptor.encrypt(
                    credentials.plaintext(),
                    CredentialContext(source.organization_id, source.id, version_id),
                )
        except TimeoutError:
            raise CredentialProtectionError() from None
        return CredentialVersion(
            id=version_id,
            organization_id=source.organization_id,
            source_id=source.id,
            key_id=envelope.key_id,
            envelope_version=envelope.version,
            wrapped_key=envelope.wrapped_key,
            nonce=envelope.nonce,
            ciphertext=envelope.ciphertext,
            created_at=utcnow(),
        )

    async def register(
        self, identity: VerifiedIdentity, payload: PostgresSourceRegistration
    ) -> SourceSnapshot:
        async with self._sessions.begin() as session:
            await lock_tenant_organization(session, identity.organization_id)
            access = await load_tenant_access(session, identity)
            require_permission(access, Permission.MANAGE_SOURCES)
            host, port = configured_endpoint(
                payload.host, payload.port, allowed_endpoints=self._allowed_endpoints
            )
            count = await session.scalar(
                select(func.count())
                .select_from(DataSource)
                .where(
                    DataSource.organization_id == access.organization_id,
                )
            )
            if count is not None and count >= 50:
                raise SourceConflict()
            source = DataSource(
                id=uuid4(),
                organization_id=access.organization_id,
                creator_membership_id=access.membership_id,
                name=payload.name,
                dialect="postgresql",
                host=host,
                port=port,
                database_name=payload.database_name,
                revision=1,
                created_at=utcnow(),
            )
            credential = await self._version(source, payload.credentials)
            source.current_credential_id = credential.id
            session.add(source)
            await session.flush()
            session.add(credential)
            await session.flush()
            await AuditRepository(session, access).record(
                SourceAction.REGISTERED, "allowed", source.id
            )
            result = _snapshot(source)
        return result

    async def list_sources(self, identity: VerifiedIdentity) -> list[SourceSnapshot]:
        async with self._sessions.begin() as session:
            access = await load_tenant_access(session, identity)
            require_permission(access, Permission.MANAGE_SOURCES)
            rows = list(
                await session.scalars(
                    select(DataSource)
                    .where(
                        DataSource.organization_id == access.organization_id,
                    )
                    .order_by(DataSource.created_at.desc(), DataSource.id.desc())
                    .limit(51)
                )
            )
            if len(rows) > 50:
                raise SourceConflict()
            return [_snapshot(row) for row in rows]

    async def rotate(
        self,
        identity: VerifiedIdentity,
        source_id: UUID,
        credentials: PostgresCredentials,
        *,
        expected_revision: int,
    ) -> SourceSnapshot:
        async with self._sessions.begin() as session:
            await lock_tenant_organization(session, identity.organization_id)
            access = await load_tenant_access(session, identity)
            require_permission(access, Permission.MANAGE_SOURCES)
            source = await session.scalar(
                select(DataSource).where(
                    DataSource.id == source_id,
                    DataSource.organization_id == access.organization_id,
                    DataSource.revoked_at.is_(None),
                )
            )
            if source is None:
                raise SourceUnavailable()
            if source.revision != expected_revision:
                raise SourceConflict()
            count = await session.scalar(
                select(func.count())
                .select_from(CredentialVersion)
                .where(
                    CredentialVersion.organization_id == access.organization_id,
                    CredentialVersion.source_id == source.id,
                )
            )
            if count is not None and count >= 20:
                raise SourceConflict()
            credential = await self._version(source, credentials)
            session.add(credential)
            await session.flush()
            source.current_credential_id = credential.id
            source.revision += 1
            await AuditRepository(session, access).record(
                SourceAction.CREDENTIAL_ROTATED, "allowed", source.id
            )
            result = _snapshot(source)
        return result

    async def revoke(
        self, identity: VerifiedIdentity, source_id: UUID, *, expected_revision: int
    ) -> SourceSnapshot:
        async with self._sessions.begin() as session:
            await lock_tenant_organization(session, identity.organization_id)
            access = await load_tenant_access(session, identity)
            require_permission(access, Permission.MANAGE_SOURCES)
            source = await session.scalar(
                select(DataSource).where(
                    DataSource.id == source_id,
                    DataSource.organization_id == access.organization_id,
                )
            )
            if source is None:
                raise SourceUnavailable()
            if source.revision != expected_revision:
                raise SourceConflict()
            if source.revoked_at is None:
                source.revoked_at = utcnow()
                source.revision += 1
                await AuditRepository(session, access).record(
                    SourceAction.REVOKED, "allowed", source.id
                )
            result = _snapshot(source)
        return result
