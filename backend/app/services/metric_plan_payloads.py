import hashlib
from dataclasses import dataclass, field
from datetime import UTC, date, datetime
from decimal import Decimal, InvalidOperation
from typing import Literal, Self
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, SecretBytes, model_validator

from ai_engine.analytics.calendar import (
    CalendarMonth,
    CompleteMonthWindow,
    complete_calendar_months,
)
from ai_engine.sql.admission import (
    Binding,
    BoundValue,
    SQLAdmission,
    SQLRejected,
    validate_bindings,
)
from backend.app.connectors.credentials import (
    CredentialDecryptor,
    CredentialEncryptor,
    CredentialEnvelope,
    CredentialProtectionError,
)
from backend.app.security.source_policy import SourceScope
from backend.app.services.column_policy import ColumnPolicyState
from backend.app.services.metric_plans import MetricQueryPlan
from backend.app.services.source_grants import SourceAccessFence


class MetricPlanProtectionError(Exception):
    def __init__(self) -> None:
        super().__init__("Metric plan protection failed.")


class _Payload(BaseModel):
    model_config = ConfigDict(strict=True, frozen=True, extra="forbid", hide_input_in_errors=True)


class PlanBinding(_Payload):
    name: str = Field(pattern=r"^[A-Za-z_][A-Za-z0-9_]{0,62}$")
    kind: Literal["null", "text", "integer", "float", "boolean", "decimal", "date", "datetime"]
    encoded: str = Field(max_length=8192, repr=False)

    @classmethod
    def from_binding(cls, binding: Binding) -> Self:
        validate_bindings((binding,))
        kind, encoded = _encode(binding.value)
        return cls(name=binding.name, kind=kind, encoded=encoded)

    def binding(self) -> Binding:
        value: BoundValue
        try:
            match self.kind:
                case "null":
                    value = None
                case "text":
                    value = self.encoded
                case "integer":
                    value = int(self.encoded)
                case "float":
                    value = float.fromhex(self.encoded)
                case "boolean":
                    if self.encoded not in ("true", "false"):
                        raise ValueError("Invalid boolean")
                    value = self.encoded == "true"
                case "decimal":
                    value = Decimal(self.encoded)
                case "date":
                    value = date.fromisoformat(self.encoded)
                case "datetime":
                    value = datetime.fromisoformat(self.encoded)
            binding = Binding(self.name, value)
            validate_bindings((binding,))
            if _encode(value) != (self.kind, self.encoded):
                raise ValueError("Noncanonical binding")
            return binding
        except (ValueError, OverflowError, InvalidOperation, SQLRejected):
            raise ValueError("Unsupported plan binding") from None

    @model_validator(mode="after")
    def valid_value(self) -> Self:
        self.binding()
        return self


def _encode(
    value: BoundValue,
) -> tuple[
    Literal["null", "text", "integer", "float", "boolean", "decimal", "date", "datetime"], str
]:
    if value is None:
        return "null", ""
    if type(value) is bool:
        return "boolean", "true" if value else "false"
    if type(value) is str:
        return "text", value
    if type(value) is int:
        return "integer", str(value)
    if type(value) is float:
        return "float", value.hex()
    if type(value) is Decimal:
        return "decimal", str(value)
    if type(value) is datetime:
        return "datetime", value.isoformat()
    if type(value) is date:
        return "date", value.isoformat()
    raise ValueError("Unsupported plan binding")


class PlanStatement(_Payload):
    month: CalendarMonth
    sql: str = Field(repr=False)
    sql_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    bindings: tuple[PlanBinding, ...] = Field(max_length=64, repr=False)
    schema_version_id: UUID
    resolved_columns: tuple[str, ...] = Field(max_length=256)
    row_limit: int = Field(ge=1, le=1000)
    dialect: Literal["postgres"] = "postgres"
    policy_version: Literal["postgres-single-table-v1"] = "postgres-single-table-v1"
    status: Literal["requires_execution_gates"] = "requires_execution_gates"

    @model_validator(mode="after")
    def bounded_statement(self) -> Self:
        raw = self.sql.encode("utf-8")
        if not 1 <= len(raw) <= 8192 or hashlib.sha256(raw).hexdigest() != self.sql_sha256:
            raise ValueError("Unsupported plan statement")
        validate_bindings(tuple(binding.binding() for binding in self.bindings))
        return self

    @classmethod
    def from_admission(cls, month: CalendarMonth, admission: SQLAdmission) -> Self:
        return cls(
            month=month,
            sql=admission.sql,
            sql_sha256=admission.sql_sha256,
            bindings=tuple(PlanBinding.from_binding(binding) for binding in admission.bindings),
            schema_version_id=admission.schema_version_id,
            resolved_columns=admission.resolved_columns,
            row_limit=admission.row_limit,
            dialect=admission.dialect,
            policy_version=admission.policy_version,
            status=admission.status,
        )


class MetricPlanPayload(_Payload):
    version: Literal["metric-query-plan-v1"] = "metric-query-plan-v1"
    source_id: UUID
    metric_version_id: UUID
    approval_id: UUID
    source_fence: SourceAccessFence
    column_policy: ColumnPolicyState
    calendar: CompleteMonthWindow
    queries: tuple[PlanStatement, ...] = Field(min_length=1, max_length=6, repr=False)
    status: Literal["requires_execution_gates"] = "requires_execution_gates"

    @classmethod
    def from_plan(cls, plan: MetricQueryPlan) -> Self:
        return cls(
            source_id=plan.source_id,
            metric_version_id=plan.metric_version_id,
            approval_id=plan.approval_id,
            source_fence=plan.source_fence,
            column_policy=plan.column_policy,
            calendar=plan.calendar,
            queries=tuple(
                PlanStatement.from_admission(query.month, query.admission) for query in plan.queries
            ),
            status=plan.status,
        )

    @model_validator(mode="after")
    def coherent_pins_and_budget(self) -> Self:
        grant, policy = self.source_fence.grant, self.column_policy
        calendar = complete_calendar_months(
            reference_clock=self.calendar.reference_clock_utc,
            timezone=self.calendar.timezone,
            count=len(self.queries),
        )
        if (
            grant.source_id != self.source_id
            or policy.source_id != self.source_id
            or policy.membership_id != grant.membership_id
            or grant.scope != SourceScope.QUERY_EXECUTE
            or policy.scope != SourceScope.QUERY_EXECUTE
            or not grant.enabled
            or not policy.enabled
            or policy.eligibility_revision != grant.revision
            or any(
                type(revision) is not int or not 1 <= revision <= 2**31 - 1
                for revision in (
                    self.source_fence.user_revision,
                    grant.revision,
                    grant.membership_revision,
                    grant.source_revision,
                    policy.revision,
                    policy.eligibility_revision,
                )
            )
            or self.calendar != calendar
            or tuple(query.month for query in self.queries) != self.calendar.months
            or any(query.schema_version_id != policy.catalog_version_id for query in self.queries)
            or len(self.plaintext().get_secret_value()) > 16384
        ):
            raise ValueError("Unsupported metric plan payload")
        return self

    def plaintext(self) -> SecretBytes:
        return SecretBytes(self.model_dump_json().encode("utf-8"))

    def matches_current_plan(self, plan: MetricQueryPlan) -> bool:
        """Exact content comparison only, not a permission check or execution capability."""
        return self.plaintext() == self.from_plan(plan).plaintext()


@dataclass(frozen=True)
class MetricPlanContext:
    organization_id: UUID
    creator_membership_id: UUID
    job_id: UUID
    lease_token: UUID = field(repr=False)
    plan_id: UUID
    source_id: UUID
    metric_version_id: UUID
    catalog_version_id: UUID
    created_at: datetime
    expires_at: datetime

    def associated_data(self) -> bytes:
        try:
            if (
                self.created_at.utcoffset() is None
                or self.expires_at.utcoffset() is None
                or self.expires_at <= self.created_at
            ):
                raise MetricPlanProtectionError()
            clocks = tuple(
                clock.astimezone(UTC).isoformat(timespec="microseconds").encode("ascii")
                for clock in (self.created_at, self.expires_at)
            )
        except (OverflowError, ValueError):
            raise MetricPlanProtectionError() from None
        return (
            b"QueryPilot/metric-query-plan/v1\x00"
            + b"".join(
                value.bytes
                for value in (
                    self.organization_id,
                    self.creator_membership_id,
                    self.job_id,
                    self.lease_token,
                    self.plan_id,
                    self.source_id,
                    self.metric_version_id,
                    self.catalog_version_id,
                )
            )
            + b"\x00".join(clocks)
        )


def _require_context(payload: MetricPlanPayload, context: MetricPlanContext) -> None:
    if (
        payload.source_fence.organization_id != context.organization_id
        or payload.source_fence.grant.membership_id != context.creator_membership_id
        or payload.source_id != context.source_id
        or payload.metric_version_id != context.metric_version_id
        or payload.column_policy.catalog_version_id != context.catalog_version_id
    ):
        raise MetricPlanProtectionError()


class MetricPlanEncryptor:
    def __init__(self, encryptor: CredentialEncryptor) -> None:
        self._encryptor = encryptor

    async def encrypt(
        self, payload: MetricPlanPayload, context: MetricPlanContext
    ) -> CredentialEnvelope:
        try:
            canonical = MetricPlanPayload.model_validate_json(
                payload.plaintext().get_secret_value(), strict=True
            )
            _require_context(canonical, context)
            return await self._encryptor.encrypt(canonical.plaintext(), context)
        except (CredentialProtectionError, ValueError, SQLRejected):
            raise MetricPlanProtectionError() from None


class MetricPlanDecryptor:
    def __init__(self, decryptor: CredentialDecryptor) -> None:
        self._decryptor = decryptor

    async def decrypt(
        self, envelope: CredentialEnvelope, context: MetricPlanContext
    ) -> MetricPlanPayload:
        try:
            plaintext = await self._decryptor.decrypt(envelope, context)
            payload = MetricPlanPayload.model_validate_json(
                plaintext.get_secret_value(), strict=True
            )
            _require_context(payload, context)
            if payload.plaintext() != plaintext:
                raise MetricPlanProtectionError()
            return payload
        except (CredentialProtectionError, ValueError, SQLRejected):
            raise MetricPlanProtectionError() from None
