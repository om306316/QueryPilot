import json
from collections.abc import Callable
from decimal import Decimal

import pytest
from pydantic import JsonValue

from ai_engine.sql.explain import (
    EstimateDisposition,
    EstimatePolicy,
    EstimateReason,
    ExplainRejected,
    assess_postgres_explain,
)


def node(changes: dict[str, JsonValue] | None = None) -> dict[str, JsonValue]:
    value: dict[str, JsonValue] = {
        "Node Type": "Seq Scan",
        "Total Cost": 2.5,
        "Plan Rows": 10,
        "Plan Width": 8,
        "Relation Name": "must-not-echo",
    }
    value.update(changes or {})
    return value


def document(root: dict[str, JsonValue] | None = None) -> bytes:
    return json.dumps(
        [{"Plan": root if root is not None else node()}], separators=(",", ":")
    ).encode()


@pytest.mark.parametrize(
    ("cost", "disposition", "reasons"),
    [
        ("10000", EstimateDisposition.WITHIN_ESTIMATE, ()),
        ("10000.000001", EstimateDisposition.REVIEW, (EstimateReason.COST_SOFT,)),
        ("100000", EstimateDisposition.REVIEW, (EstimateReason.COST_SOFT,)),
        ("100000.000001", EstimateDisposition.REJECTED, (EstimateReason.COST_HARD,)),
    ],
)
def test_exact_decimal_cost_thresholds_are_not_binary_float_comparisons(
    cost: str, disposition: EstimateDisposition, reasons: tuple[EstimateReason, ...]
) -> None:
    raw = document().replace(b"2.5", cost.encode(), 1)
    result = assess_postgres_explain(raw)
    assert result.disposition == disposition and result.reasons == reasons
    assert result.estimate.total_cost == Decimal(cost)
    assert "must-not-echo" not in repr(result)


@pytest.mark.parametrize(
    ("rows", "disposition", "reason"),
    [
        (100000, EstimateDisposition.WITHIN_ESTIMATE, None),
        (100001, EstimateDisposition.REVIEW, EstimateReason.ROWS_SOFT),
        (1000000, EstimateDisposition.REVIEW, EstimateReason.ROWS_SOFT),
        (1000001, EstimateDisposition.REJECTED, EstimateReason.ROWS_HARD),
    ],
)
def test_child_cardinality_cannot_be_hidden_by_a_small_root_limit(
    rows: int, disposition: EstimateDisposition, reason: EstimateReason | None
) -> None:
    root = node({"Node Type": "Limit", "Plan Rows": 1, "Plans": [node({"Plan Rows": rows})]})
    result = assess_postgres_explain(document(root))
    assert result.disposition == disposition
    assert result.reasons == (() if reason is None else (reason,))
    assert result.estimate.max_node_rows == rows and result.estimate.node_count == 2


@pytest.mark.parametrize(
    ("volume", "disposition", "reason"),
    [
        (67108864, EstimateDisposition.WITHIN_ESTIMATE, None),
        (67108865, EstimateDisposition.REVIEW, EstimateReason.VOLUME_SOFT),
        (268435456, EstimateDisposition.REVIEW, EstimateReason.VOLUME_SOFT),
        (268435457, EstimateDisposition.REJECTED, EstimateReason.VOLUME_HARD),
    ],
)
def test_estimated_row_volume_has_independent_exact_soft_and_hard_thresholds(
    volume: int, disposition: EstimateDisposition, reason: EstimateReason | None
) -> None:
    result = assess_postgres_explain(document(node({"Plan Rows": 1, "Plan Width": volume})))
    assert result.disposition == disposition
    assert result.reasons == (() if reason is None else (reason,))
    assert result.estimate.max_row_volume_bytes == volume


def test_hard_rejection_wins_without_losing_other_exceeded_estimates() -> None:
    result = assess_postgres_explain(
        document(node({"Total Cost": 100001, "Plan Rows": 100001, "Plan Width": 3000}))
    )
    assert result.disposition == EstimateDisposition.REJECTED
    assert result.reasons == (
        EstimateReason.COST_HARD,
        EstimateReason.ROWS_SOFT,
        EstimateReason.VOLUME_HARD,
    )


@pytest.mark.parametrize(
    ("changes", "rule"),
    [
        ({"Node Type": "Function Scan"}, "unsupported_plan_node"),
        ({"Node Type": "Custom Scan"}, "unsupported_plan_node"),
        ({"Node Type": "ModifyTable"}, "unsupported_plan_node"),
        ({"Actual Rows": 3}, "executed_plan"),
        ({"Plan Rows": None}, "invalid_integer_estimate"),
        ({"Plan Rows": True}, "invalid_integer_estimate"),
        ({"Plan Rows": 1.0}, "invalid_integer_estimate"),
        ({"Plan Rows": -1}, "invalid_integer_estimate"),
        ({"Plan Width": 2**31}, "invalid_integer_estimate"),
        ({"Total Cost": None}, "invalid_cost_estimate"),
        ({"Total Cost": "must-not-echo"}, "invalid_cost_estimate"),
        ({"Total Cost": True}, "invalid_cost_estimate"),
        ({"Total Cost": -1}, "invalid_cost_estimate"),
        ({"Plans": None}, "invalid_children"),
        ({"Plans": [None]}, "invalid_children"),
    ],
)
def test_unknown_missing_executed_or_malformed_plan_data_never_produces_an_estimate(
    changes: dict[str, JsonValue], rule: str
) -> None:
    with pytest.raises(ExplainRejected) as error:
        assess_postgres_explain(document(node(changes)))
    assert error.value.rule == rule
    assert "must-not-echo" not in str(error.value)


@pytest.mark.parametrize(
    ("raw", "rule"),
    [
        (b"{}", "invalid_document"),
        (b"[]", "invalid_document"),
        (b"[{},{}]", "invalid_document"),
        (b"[{}]", "missing_plan"),
        (b'[{"Plan":null}]', "missing_plan"),
        (b'[{"Execution Time":0}]', "executed_plan"),
        (b'[{"Triggers":[]}]', "executed_plan"),
        (b'[{"Plan":{},"Plan":{}}]', "duplicate_key"),
        (document().replace(b"2.5", b"NaN"), "nonfinite_number"),
        (document().replace(b"2.5", b"1e999999999999999999999"), "invalid_json"),
        (document().replace(b"2.5", b"0.0000001"), "invalid_cost_estimate"),
        (document().decode().encode("utf-16"), "invalid_json"),
        (b'{"padding":' + b"[" * 1500 + b"0" + b"]" * 1500 + b"}", "document_depth"),
    ],
)
def test_strict_json_and_estimate_representation_fail_with_static_rule_ids(
    raw: bytes, rule: str
) -> None:
    with pytest.raises(ExplainRejected) as error:
        assess_postgres_explain(raw)
    assert error.value.rule == rule


@pytest.mark.parametrize("overflow", [0, 1])
def test_exact_raw_document_byte_budget(overflow: int) -> None:
    value = [{"Plan": node(), "padding": ""}]
    overhead = len(json.dumps(value, separators=(",", ":")).encode())
    value[0]["padding"] = "x" * (65536 - overhead + overflow)
    raw = json.dumps(value, separators=(",", ":")).encode()
    assert len(raw) == 65536 + overflow
    if overflow:
        with pytest.raises(ExplainRejected, match="document_budget"):
            assess_postgres_explain(raw)
    else:
        assert assess_postgres_explain(raw).estimate.node_count == 1


@pytest.mark.parametrize("overflow", [0, 1])
def test_exact_plan_node_budget(overflow: int) -> None:
    root = node({"Node Type": "Gather", "Plans": [node() for _ in range(255 + overflow)]})
    if overflow:
        with pytest.raises(ExplainRejected, match="plan_budget"):
            assess_postgres_explain(document(root))
    else:
        assert assess_postgres_explain(document(root)).estimate.node_count == 256


@pytest.mark.parametrize("overflow", [0, 1])
def test_exact_plan_depth_budget(overflow: int) -> None:
    root = node()
    for _ in range(31 + overflow):
        root = node({"Node Type": "Limit", "Plans": [root]})
    if overflow:
        with pytest.raises(ExplainRejected, match="plan_budget"):
            assess_postgres_explain(document(root))
    else:
        assert assess_postgres_explain(document(root)).estimate.depth == 32


@pytest.mark.parametrize(
    "build",
    [
        lambda: EstimatePolicy(soft_total_cost=Decimal("NaN")),
        lambda: EstimatePolicy(soft_total_cost=Decimal("-1")),
        lambda: EstimatePolicy(soft_total_cost=Decimal("100001")),
        lambda: EstimatePolicy(soft_node_rows=True),
        lambda: EstimatePolicy(hard_node_rows=99999),
    ],
)
def test_invalid_or_inverted_policies_do_not_silently_change_thresholds(
    build: Callable[[], EstimatePolicy],
) -> None:
    with pytest.raises(ValueError, match="Invalid planner-estimate policy"):
        build()


@pytest.mark.parametrize("overflow", [0, 1])
def test_json_metadata_depth_is_bounded_before_decoding(overflow: int) -> None:
    nested: JsonValue = 0
    for _ in range(126 + overflow):
        nested = [nested]
    raw = json.dumps([{"Plan": node(), "metadata": nested}], separators=(",", ":")).encode()
    if overflow:
        with pytest.raises(ExplainRejected, match="document_depth"):
            assess_postgres_explain(raw)
    else:
        assert assess_postgres_explain(raw).estimate.node_count == 1


def test_escaped_quotes_and_brackets_inside_strings_do_not_change_json_depth() -> None:
    root = node({"Relation Name": '\\"[' * 500 + '"]}' * 500})
    assert assess_postgres_explain(document(root)).estimate.node_count == 1
