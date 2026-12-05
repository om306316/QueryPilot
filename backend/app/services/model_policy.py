import json
from datetime import timedelta
from uuid import UUID, uuid4

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from backend.app.models.model_policy import (
    ModelProfile,
    ModelProfileRevocation,
    ModelQuestionConsent,
)
from backend.app.models.tenancy import Membership, User
from backend.app.repositories.audit import AuditRepository
from backend.app.security.authorization import Role, TenantAccess, VerifiedIdentity
from backend.app.security.model_policy import (
    ModelPolicyAction,
    ModelPolicyConflict,
    ModelPolicyUnavailable,
    ProfileReceipt,
    ProviderProfile,
    QuestionConsent,
)
from backend.app.services.analysis_jobs import (
    database_clock,
    load_owned_request,
    require_current_request,
)
from backend.app.services.analysis_questions import load_question_owner


def _consent(row: ModelQuestionConsent) -> QuestionConsent:
    return QuestionConsent(row.id, row.request_id, row.profile_id, row.expires_at)


async def load_live_profile(
    session: AsyncSession, organization_id: UUID, profile_id: UUID
) -> tuple[ModelProfile, ProviderProfile]:
    profile = await session.scalar(
        select(ModelProfile).where(
            ModelProfile.organization_id == organization_id,
            ModelProfile.id == profile_id,
        )
    )
    if profile is None or profile.expires_at <= await database_clock(session):
        raise ModelPolicyUnavailable()
    revoked = await session.scalar(
        select(ModelProfileRevocation.id).where(
            ModelProfileRevocation.organization_id == organization_id,
            ModelProfileRevocation.profile_id == profile.id,
        )
    )
    registrar = await session.scalar(
        select(Membership)
        .join(User)
        .where(
            Membership.organization_id == organization_id,
            Membership.id == profile.creator_membership_id,
            Membership.enabled.is_(True),
            Membership.role == Role.ADMIN,
            Membership.revision == profile.membership_revision,
            User.enabled.is_(True),
            User.auth_revision == profile.user_revision,
        )
    )
    if revoked is not None or registrar is None:
        raise ModelPolicyUnavailable()
    try:
        descriptor = ProviderProfile.model_validate_json(
            json.dumps(profile.configuration), strict=True
        )
    except ValidationError:
        raise ModelPolicyUnavailable() from None
    return profile, descriptor


async def load_question_consent(
    session: AsyncSession, access: TenantAccess, request_id: UUID
) -> tuple[ModelQuestionConsent, ModelProfile, ProviderProfile]:
    row = await session.scalar(
        select(ModelQuestionConsent).where(
            ModelQuestionConsent.organization_id == access.organization_id,
            ModelQuestionConsent.creator_membership_id == access.membership_id,
            ModelQuestionConsent.request_id == request_id,
        )
    )
    if row is None or row.expires_at <= await database_clock(session):
        raise ModelPolicyUnavailable()
    policy, descriptor = await load_live_profile(session, access.organization_id, row.profile_id)
    return row, policy, descriptor


class ModelPolicyService:
    """Question-text consent only; no source metadata, credential resolution or dispatch."""

    def __init__(self, sessions: async_sessionmaker[AsyncSession]) -> None:
        self._sessions = sessions

    async def register(
        self, identity: VerifiedIdentity, configuration: ProviderProfile
    ) -> ProfileReceipt:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            if access.role != Role.ADMIN:
                raise ModelPolicyUnavailable()
            slot = (
                await session.scalar(
                    select(func.max(ModelProfile.slot)).where(
                        ModelProfile.organization_id == access.organization_id
                    )
                )
                or 0
            ) + 1
            if slot > 100:
                raise ModelPolicyConflict()
            now = await database_clock(session)
            row = ModelProfile(
                id=uuid4(),
                organization_id=access.organization_id,
                creator_membership_id=access.membership_id,
                slot=slot,
                user_revision=identity.auth_revision,
                membership_revision=access.membership_revision,
                configuration=configuration.model_dump(mode="json"),
                created_at=now,
                expires_at=now + timedelta(days=7),
            )
            session.add(row)
            await session.flush()
            await AuditRepository(session, access).record(
                ModelPolicyAction.REGISTERED, "allowed", row.id
            )
            return ProfileReceipt(row.id, row.expires_at)

    async def revoke(self, identity: VerifiedIdentity, profile_id: UUID) -> None:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            if access.role != Role.ADMIN:
                raise ModelPolicyUnavailable()
            profile = await session.scalar(
                select(ModelProfile.id).where(
                    ModelProfile.id == profile_id,
                    ModelProfile.organization_id == access.organization_id,
                )
            )
            if profile is None:
                raise ModelPolicyUnavailable()
            existing = await session.scalar(
                select(ModelProfileRevocation.id).where(
                    ModelProfileRevocation.profile_id == profile_id,
                    ModelProfileRevocation.organization_id == access.organization_id,
                )
            )
            if existing is not None:
                return
            session.add(
                ModelProfileRevocation(
                    id=uuid4(),
                    organization_id=access.organization_id,
                    profile_id=profile_id,
                    creator_membership_id=access.membership_id,
                    created_at=await database_clock(session),
                )
            )
            await session.flush()
            await AuditRepository(session, access).record(
                ModelPolicyAction.REVOKED, "allowed", profile_id
            )

    async def consent(
        self, identity: VerifiedIdentity, request_id: UUID, profile_id: UUID
    ) -> QuestionConsent:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            require_current_request(
                await load_owned_request(session, access, request_id), access, identity
            )
            profile, _ = await load_live_profile(session, access.organization_id, profile_id)
            existing = await session.scalar(
                select(ModelQuestionConsent).where(
                    ModelQuestionConsent.organization_id == access.organization_id,
                    ModelQuestionConsent.creator_membership_id == access.membership_id,
                    ModelQuestionConsent.request_id == request_id,
                )
            )
            now = await database_clock(session)
            if existing is not None:
                if existing.profile_id != profile_id or existing.expires_at <= now:
                    raise ModelPolicyConflict()
                return _consent(existing)
            row = ModelQuestionConsent(
                id=uuid4(),
                organization_id=access.organization_id,
                creator_membership_id=access.membership_id,
                request_id=request_id,
                profile_id=profile_id,
                created_at=now,
                expires_at=min(profile.expires_at, now + timedelta(seconds=300)),
            )
            session.add(row)
            await session.flush()
            await AuditRepository(session, access).record(
                ModelPolicyAction.CONSENTED, "allowed", row.id
            )
            return _consent(row)

    async def resolve(
        self, identity: VerifiedIdentity, request_id: UUID
    ) -> tuple[QuestionConsent, ProviderProfile]:
        async with self._sessions.begin() as session:
            access = await load_question_owner(session, identity)
            require_current_request(
                await load_owned_request(session, access, request_id), access, identity
            )
            row, _, descriptor = await load_question_consent(session, access, request_id)
            return _consent(row), descriptor
