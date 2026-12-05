import asyncio
from datetime import UTC, datetime
from unittest.mock import Mock
from uuid import uuid4

import pytest
from sqlglot import exp, parse_one

from ai_engine.analytics.calendar import complete_calendar_months
from ai_engine.sql.admission import AuthorizedRelation, SQLRejected
from backend.app.security.authorization import VerifiedIdentity
from backend.app.services.metric_plans import (
    MetricPlanningRejected,
    MetricPlanningService,
    compile_metric_month,
    selected_metric,
)
from backend.tests.test_semantic_metrics import catalog, definition


def relation(**changes) -> AuthorizedRelation:
    return AuthorizedRelation(
        **(
            {
                "schema_version_id": uuid4(),
                "schema": "ledger",
                "table": "entries",
                "columns": frozenset(column.name for column in catalog().relations[0].columns),
            }
            | changes
        )
    )


def window():
    return complete_calendar_months(
        reference_clock=datetime(2026, 4, 1, tzinfo=UTC),
        timezone="UTC",
        count=2,
    )


def test_metric_ast_compilation_binds_money_status_and_frozen_half_open_months() -> None:
    admitted = compile_metric_month(definition(), window().months[1], relation(), max_rows=17)
    tree = parse_one(admitted.sql, read="postgres")
    assert isinstance(tree, exp.Select) and len(list(tree.find_all(exp.Table))) == 1
    assert len(list(tree.find_all(exp.Sum))) == 1
    assert tree.args["group"].expressions[0].name == "region"
    assert admitted.row_limit == 17 and admitted.status == "requires_execution_gates"
    assert admitted.resolved_columns == ("amount", "currency", "event_time", "region", "status")
    bindings = {binding.name: binding.value for binding in admitted.bindings}
    assert bindings == {
        "period_start": datetime(2026, 3, 1, tzinfo=UTC),
        "period_end": datetime(2026, 4, 1, tzinfo=UTC),
        "currency": "USD",
        "filter_0": "captured",
    }
    for private in ("USD", "captured", "2026-03-01"):
        assert private not in admitted.sql
    assert "captured" not in repr(admitted)


def test_explicit_empty_dimensions_never_group_or_require_unrequested_columns() -> None:
    selected = selected_metric(definition(), ())
    admitted = compile_metric_month(
        selected,
        window().months[0],
        relation(columns=frozenset({"id", "event_time", "amount", "currency", "status"})),
    )
    tree = parse_one(admitted.sql, read="postgres")
    assert tree.args.get("group") is None
    assert "region" not in admitted.resolved_columns
    assert len(tree.expressions) == 1
    assert selected_metric(definition(), None) == definition()


@pytest.mark.parametrize("dimensions", [("region", "region"), ("hidden",), ("Region",), ["region"]])
def test_dimension_selection_never_guesses_repeats_or_widens_approved_names(dimensions) -> None:
    with pytest.raises(MetricPlanningRejected):
        selected_metric(definition(), dimensions)


def test_metric_filter_injection_is_only_a_binding_and_count_is_not_monetary_sum() -> None:
    malicious = definition(filters=[{"column": "status", "equals": "' OR 1=1--"}])
    admitted = compile_metric_month(malicious, window().months[0], relation())
    assert "' OR 1=1--" not in admitted.sql
    assert {item.name: item.value for item in admitted.bindings}["filter_0"] == "' OR 1=1--"
    counted = compile_metric_month(
        definition(formula={"operator": "count_rows"}, dimensions=[]),
        window().months[0],
        relation(),
    )
    assert list(parse_one(counted.sql, read="postgres").find_all(exp.Count))
    assert "currency" not in counted.resolved_columns
    assert len(counted.bindings) == 3


@pytest.mark.parametrize("rows", [True, 0, 1001])
def test_metric_compiler_rejects_invalid_row_caps(rows) -> None:
    with pytest.raises(MetricPlanningRejected):
        compile_metric_month(definition(), window().months[0], relation(), max_rows=rows)


def test_metric_compiler_never_widens_column_grants_or_accepts_ambiguous_output_aliases() -> None:
    with pytest.raises(SQLRejected, match="unauthorized_column"):
        compile_metric_month(
            definition(),
            window().months[0],
            relation(columns=frozenset({"id", "event_time"})),
        )
    with pytest.raises(MetricPlanningRejected):
        compile_metric_month(
            definition(dimensions=[{"name": "metric_value", "column": "region"}]),
            window().months[0],
            relation(),
        )
    with pytest.raises(MetricPlanningRejected):
        compile_metric_month(definition(), window().months[0], relation(table="different"))


@pytest.mark.parametrize("months", [True, 0, 7])
def test_planner_rejects_unbounded_fanout_before_opening_a_transaction(months) -> None:
    sessions = Mock()
    with pytest.raises(MetricPlanningRejected):
        asyncio.run(
            MetricPlanningService(sessions).plan(
                VerifiedIdentity(uuid4(), uuid4()),
                uuid4(),
                "captured_revenue",
                expected_metric_version_id=uuid4(),
                reference_clock=datetime(2026, 4, 1, tzinfo=UTC),
                timezone="UTC",
                months=months,
            )
        )
    sessions.begin.assert_not_called()


def test_compiler_preserves_frozen_local_month_boundaries_across_dst() -> None:
    calendar = complete_calendar_months(
        reference_clock=datetime(2026, 4, 1, 12, tzinfo=UTC),
        timezone="America/New_York",
        count=1,
    )
    admitted = compile_metric_month(definition(), calendar.months[0], relation())
    bindings = {item.name: item.value for item in admitted.bindings}
    assert bindings["period_start"] == datetime(2026, 3, 1, 5, tzinfo=UTC)
    assert bindings["period_end"] == datetime(2026, 4, 1, 4, tzinfo=UTC)
