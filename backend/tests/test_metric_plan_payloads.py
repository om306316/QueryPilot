import asyncio
import hashlib
from dataclasses import replace
from datetime import UTC, date, datetime, timedelta, timezone
from decimal import Decimal
from uuid import uuid4

import pytest
from pydantic import SecretBytes, ValidationError

from ai_engine.sql.admission import AuthorizedRelation, Binding, admit_postgres
from backend.app.security.analysis_outcomes import OutcomeContext
from backend.app.security.source_policy import SourceScope
from backend.app.services.column_policy import ColumnPolicyState
from backend.app.services.metric_plan_payloads import (
    MetricPlanContext,
    MetricPlanDecryptor,
    MetricPlanEncryptor,
    MetricPlanPayload,
    MetricPlanProtectionError,
    PlanBinding,
)
from backend.app.services.metric_plans import MetricMonthPlan, MetricQueryPlan
from backend.app.services.source_grants import SourceAccessFence, SourceGrantState
from backend.tests.test_analysis_questions import protection
from backend.tests.test_metric_plans import window


def plan():
    organization, owner, source, catalog = (uuid4() for _ in range(4))
    grant = SourceGrantState(uuid4(), source, owner, SourceScope.QUERY_EXECUTE, True, 2, 1, 1)
    fence = SourceAccessFence(organization, uuid4(), 1, grant, uuid4())
    policy = ColumnPolicyState(
        uuid4(), source, owner, SourceScope.QUERY_EXECUTE, True, 3, 2, catalog
    )
    calendar = window()
    relation = AuthorizedRelation(catalog, "ledger", "entries", frozenset({"amount", "event_time"}))
    queries = tuple(
        MetricMonthPlan(
            month,
            admit_postgres(
                "SELECT SUM(amount) FROM ledger.entries WHERE event_time>=%(start)s",
                relation,
                (Binding("start", month.start_utc),),
            ),
        )
        for month in calendar.months
    )
    return MetricQueryPlan(source, uuid4(), uuid4(), fence, policy, calendar, queries)


def context(payload):
    created = datetime(2026, 4, 1, 0, 0, 0, 123456, tzinfo=UTC)
    return MetricPlanContext(
        payload.source_fence.organization_id,
        payload.source_fence.grant.membership_id,
        uuid4(),
        uuid4(),
        uuid4(),
        payload.source_id,
        payload.metric_version_id,
        payload.column_policy.catalog_version_id,
        created,
        created + timedelta(seconds=30),
    )


@pytest.mark.parametrize(
    "value",
    [
        None,
        "' OR 1=1--",
        "2026-04-01",
        -(2**63),
        -0.0,
        True,
        Decimal("12345678901234567890.123400"),
        date(2026, 4, 1),
        datetime(2026, 4, 1, tzinfo=timezone(timedelta(hours=5, minutes=30))),
    ],
)
def test_tagged_binding_roundtrips_exact_type_and_representation(value):
    original = Binding("value", value)
    payload = PlanBinding.from_binding(original)
    restored = PlanBinding.model_validate_json(payload.model_dump_json(), strict=True).binding()
    assert type(restored.value) is type(value)
    assert restored == original
    if isinstance(value, Decimal):
        assert restored.value.as_tuple() == value.as_tuple()
    if type(value) is float:
        assert restored.value.hex() == value.hex()
    assert str(value) not in repr(payload)


@pytest.mark.parametrize(
    ("kind", "encoded"),
    [
        ("null", "null"),
        ("integer", "+1"),
        ("float", "nan"),
        ("boolean", "1"),
        ("decimal", "Infinity"),
        ("date", "20260401"),
        ("datetime", "2026-04-01T00:00:00"),
        ("text", "\u00e9" * 2049),
    ],
)
def test_noncanonical_or_unbounded_typed_bindings_fail_without_echoing_values(kind, encoded):
    with pytest.raises(ValidationError):
        PlanBinding(name="value", kind=kind, encoded=encoded)


def test_encrypted_exact_plan_roundtrip_masks_queries_and_retains_independent_authority_pins():
    async def run():
        original = plan()
        payload = MetricPlanPayload.from_plan(original)
        binding = context(payload)
        encryptor, decryptor = protection()
        envelope = await MetricPlanEncryptor(encryptor).encrypt(payload, binding)
        assert b"SELECT" not in envelope.ciphertext
        assert "SELECT" not in repr(payload)
        assert str(binding.lease_token) not in repr(binding)
        restored = await MetricPlanDecryptor(decryptor).decrypt(envelope, binding)
        assert restored == payload
        assert restored.matches_current_plan(original)
        changed_policy = replace(original.column_policy, revision=4)
        assert not restored.matches_current_plan(replace(original, column_policy=changed_policy))
        changed_grant = replace(original.source_fence.grant, revision=3)
        assert not restored.matches_current_plan(
            replace(
                original,
                source_fence=replace(original.source_fence, grant=changed_grant),
                column_policy=replace(original.column_policy, eligibility_revision=3),
            )
        )
        changed_binding = replace(
            original.queries[0].admission,
            bindings=(Binding("start", original.calendar.months[0].start_utc + timedelta(days=1)),),
        )
        assert not restored.matches_current_plan(
            replace(
                original,
                queries=(
                    replace(original.queries[0], admission=changed_binding),
                    *original.queries[1:],
                ),
            )
        )
        same_clock = replace(
            binding,
            created_at=binding.created_at.astimezone(timezone(timedelta(hours=5))),
            expires_at=binding.expires_at.astimezone(timezone(timedelta(hours=5))),
        )
        assert await MetricPlanDecryptor(decryptor).decrypt(envelope, same_clock) == payload

    asyncio.run(run())


@pytest.mark.parametrize(
    "changed",
    [
        "organization_id",
        "creator_membership_id",
        "job_id",
        "lease_token",
        "plan_id",
        "source_id",
        "metric_version_id",
        "catalog_version_id",
        "created_at",
        "expires_at",
    ],
)
def test_plan_envelope_authenticates_every_owner_source_lease_and_expiry_component(changed):
    async def run():
        payload = MetricPlanPayload.from_plan(plan())
        binding = context(payload)
        altered = replace(
            binding,
            **{
                changed: getattr(binding, changed) + timedelta(microseconds=1)
                if changed.endswith("_at")
                else uuid4()
            },
        )
        encryptor, decryptor = protection()
        envelope = await MetricPlanEncryptor(encryptor).encrypt(payload, binding)
        with pytest.raises(MetricPlanProtectionError):
            await MetricPlanDecryptor(decryptor).decrypt(envelope, altered)

    asyncio.run(run())


@pytest.mark.parametrize(
    "change", ["sql_digest", "query_scope", "column_pin", "calendar", "boundaries", "revision"]
)
def test_incoherent_sql_and_current_authority_pins_reject(change):
    original = plan()
    if change == "sql_digest":
        original = replace(
            original,
            queries=(
                replace(
                    original.queries[0],
                    admission=replace(original.queries[0].admission, sql_sha256="0" * 64),
                ),
                *original.queries[1:],
            ),
        )
    if change == "query_scope":
        original = replace(
            original,
            source_fence=replace(
                original.source_fence,
                grant=replace(original.source_fence.grant, scope=SourceScope.CATALOG_READ),
            ),
        )
    if change == "column_pin":
        original = replace(
            original, column_policy=replace(original.column_policy, catalog_version_id=uuid4())
        )
    if change == "calendar":
        original = replace(original, queries=tuple(reversed(original.queries)))
    if change == "boundaries":
        altered = replace(
            original.calendar.months[0],
            start_utc=original.calendar.months[0].start_utc + timedelta(hours=1),
        )
        original = replace(
            original,
            calendar=replace(original.calendar, months=(altered, *original.calendar.months[1:])),
            queries=(replace(original.queries[0], month=altered), *original.queries[1:]),
        )
    if change == "revision":
        original = replace(original, column_policy=replace(original.column_policy, revision=0))
    with pytest.raises(ValidationError):
        MetricPlanPayload.from_plan(original)


@pytest.mark.parametrize("change", ["whitespace", "duplicate", "unknown_version", "foreign_domain"])
def test_authenticated_noncanonical_plan_documents_and_other_purposes_reject(change):
    async def run():
        payload = MetricPlanPayload.from_plan(plan())
        binding = context(payload)
        raw = payload.plaintext().get_secret_value()
        if change == "whitespace":
            raw = b" " + raw
        if change == "duplicate":
            raw = raw.replace(
                b'"version":"metric-query-plan-v1",',
                b'"version":"metric-query-plan-v1","version":"metric-query-plan-v1",',
            )
        if change == "unknown_version":
            raw = raw.replace(b"metric-query-plan-v1", b"must-not-echo")
        purpose = binding
        if change == "foreign_domain":
            purpose = OutcomeContext(
                binding.organization_id,
                binding.creator_membership_id,
                binding.job_id,
                binding.lease_token,
                binding.plan_id,
                binding.created_at,
            )
        encryptor, decryptor = protection()
        envelope = await encryptor.encrypt(SecretBytes(raw), purpose)
        with pytest.raises(MetricPlanProtectionError) as error:
            await MetricPlanDecryptor(decryptor).decrypt(envelope, binding)
        assert "must-not-echo" not in str(error.value)

    asyncio.run(run())


def test_complete_payload_exact_byte_bound_is_enforced_before_envelope_creation():
    original = plan()
    base = len(MetricPlanPayload.from_plan(original).plaintext().get_secret_value())
    needed = 16384 - base
    first_padding = needed // 2
    queries = []
    for query, count in zip(original.queries, (first_padding, needed - first_padding), strict=True):
        raw = query.admission.sql + " " * count
        assert len(raw.encode("utf-8")) <= 8192
        queries.append(
            replace(
                query,
                admission=replace(
                    query.admission,
                    sql=raw,
                    sql_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                ),
            )
        )
    maximum = replace(original, queries=tuple(queries))
    payload = MetricPlanPayload.from_plan(maximum)
    assert len(payload.plaintext().get_secret_value()) == 16384
    query = maximum.queries[0]
    raw = query.admission.sql + " "
    too_large = replace(
        maximum,
        queries=(
            replace(
                query,
                admission=replace(
                    query.admission,
                    sql=raw,
                    sql_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
                ),
            ),
            *maximum.queries[1:],
        ),
    )
    with pytest.raises(ValidationError):
        MetricPlanPayload.from_plan(too_large)

    async def run():
        encryptor, decryptor = protection()
        binding = context(payload)
        envelope = await MetricPlanEncryptor(encryptor).encrypt(payload, binding)
        assert len(envelope.ciphertext) == 16400
        assert await MetricPlanDecryptor(decryptor).decrypt(envelope, binding) == payload

    asyncio.run(run())


@pytest.mark.parametrize(
    "change", ["foreign_source", "naive_clock", "invalid_expiry", "bypass_copy"]
)
def test_context_mismatch_or_validation_bypass_never_creates_a_plan_envelope(change):
    async def run():
        payload = MetricPlanPayload.from_plan(plan())
        binding = context(payload)
        if change == "foreign_source":
            binding = replace(binding, source_id=uuid4())
        if change == "naive_clock":
            binding = replace(binding, created_at=binding.created_at.replace(tzinfo=None))
        if change == "invalid_expiry":
            binding = replace(binding, expires_at=binding.created_at)
        if change == "bypass_copy":
            payload = payload.model_copy(update={"version": "must-not-echo"})
        encryptor, _ = protection()
        with pytest.raises(MetricPlanProtectionError):
            await MetricPlanEncryptor(encryptor).encrypt(payload, binding)

    asyncio.run(run())
