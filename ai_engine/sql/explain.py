import hashlib
import json
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from enum import StrEnum
from typing import NoReturn

_MAX_BYTES = 65536
_MAX_NODES = 256
_MAX_DEPTH = 32
_MAX_JSON_DEPTH = 128
_NODE_TYPES = frozenset(
    {
        "Result",
        "Aggregate",
        "Seq Scan",
        "Index Scan",
        "Index Only Scan",
        "Bitmap Heap Scan",
        "Bitmap Index Scan",
        "BitmapAnd",
        "BitmapOr",
        "Sort",
        "Incremental Sort",
        "Limit",
        "Group",
        "Unique",
        "Gather",
        "Gather Merge",
        "Materialize",
        "Memoize",
    }
)


class ExplainRejected(Exception):
    def __init__(self, rule: str) -> None:
        self.rule = rule
        super().__init__(f"EXPLAIN estimate rejected: {rule}.")


class EstimateDisposition(StrEnum):
    WITHIN_ESTIMATE = "within_estimate"
    REVIEW = "review_required"
    REJECTED = "rejected"


class EstimateReason(StrEnum):
    COST_SOFT = "total_cost_soft"
    COST_HARD = "total_cost_hard"
    ROWS_SOFT = "node_rows_soft"
    ROWS_HARD = "node_rows_hard"
    VOLUME_SOFT = "row_volume_soft"
    VOLUME_HARD = "row_volume_hard"


@dataclass(frozen=True)
class EstimatePolicy:
    soft_total_cost: Decimal = Decimal("10000")
    hard_total_cost: Decimal = Decimal("100000")
    soft_node_rows: int = 100000
    hard_node_rows: int = 1000000
    soft_row_volume_bytes: int = 67108864
    hard_row_volume_bytes: int = 268435456

    def __post_init__(self) -> None:
        if (
            any(
                type(value) is not Decimal or not value.is_finite()
                for value in (self.soft_total_cost, self.hard_total_cost)
            )
            or not Decimal(0)
            < self.soft_total_cost
            <= self.hard_total_cost
            <= Decimal("1000000000000")
            or any(
                type(soft) is not int or type(hard) is not int or not 1 <= soft <= hard <= 2**63 - 1
                for soft, hard in (
                    (self.soft_node_rows, self.hard_node_rows),
                    (self.soft_row_volume_bytes, self.hard_row_volume_bytes),
                )
            )
        ):
            raise ValueError("Invalid planner-estimate policy")


@dataclass(frozen=True)
class ExplainEstimate:
    total_cost: Decimal
    max_node_rows: int
    max_row_volume_bytes: int
    node_count: int
    depth: int


@dataclass(frozen=True)
class ExplainAssessment:
    disposition: EstimateDisposition
    reasons: tuple[EstimateReason, ...]
    estimate: ExplainEstimate
    policy: EstimatePolicy
    explain_sha256: str


def _pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ExplainRejected("duplicate_key")
        result[key] = value
    return result


def _constant(value: str) -> NoReturn:
    raise ExplainRejected("nonfinite_number")


def _integer(value: object, maximum: int) -> int:
    if type(value) is not int or not 0 <= value <= maximum:
        raise ExplainRejected("invalid_integer_estimate")
    return value


def _cost(value: object) -> Decimal:
    if not isinstance(value, (int, Decimal)) or isinstance(value, bool):
        raise ExplainRejected("invalid_cost_estimate")
    cost = Decimal(value)
    exponent = cost.as_tuple().exponent
    if (
        not cost.is_finite()
        or not Decimal(0) <= cost <= Decimal("1000000000000000000")
        or len(cost.as_tuple().digits) > 24
        or not isinstance(exponent, int)
        or not -6 <= exponent <= 18
    ):
        raise ExplainRejected("invalid_cost_estimate")
    return cost


def _check_json_depth(raw: bytes) -> None:
    depth, quoted, escaped = 0, False, False
    for character in raw:
        if quoted:
            if escaped:
                escaped = False
            elif character == 92:
                escaped = True
            elif character == 34:
                quoted = False
        elif character == 34:
            quoted = True
        elif character in (91, 123):
            depth += 1
            if depth > _MAX_JSON_DEPTH:
                raise ExplainRejected("document_depth")
        elif character in (93, 125):
            depth -= 1
    # The JSON decoder remains responsible for complete syntax validation.


def _estimate(raw: bytes) -> ExplainEstimate:
    if type(raw) is not bytes or not 1 <= len(raw) <= _MAX_BYTES:
        raise ExplainRejected("document_budget")
    _check_json_depth(raw)
    try:
        value: object = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_pairs,
            parse_float=Decimal,
            parse_constant=_constant,
        )
    except (ValueError, RecursionError, InvalidOperation):
        raise ExplainRejected("invalid_json") from None
    if not isinstance(value, list) or len(value) != 1 or not isinstance(value[0], dict):
        raise ExplainRejected("invalid_document")
    document = value[0]
    if "Execution Time" in document or "Triggers" in document:
        raise ExplainRejected("executed_plan")
    root = document.get("Plan")
    if not isinstance(root, dict):
        raise ExplainRejected("missing_plan")
    total_cost = _cost(root.get("Total Cost"))
    queue: list[tuple[dict[str, object], int]] = [(root, 1)]
    count, depth, max_rows, max_volume = 0, 0, 0, 0
    while queue:
        node, level = queue.pop()
        count += 1
        if count > _MAX_NODES or level > _MAX_DEPTH:
            raise ExplainRejected("plan_budget")
        node_type = node.get("Node Type")
        if type(node_type) is not str or node_type not in _NODE_TYPES:
            raise ExplainRejected("unsupported_plan_node")
        if any(key.startswith("Actual ") for key in node):
            raise ExplainRejected("executed_plan")
        _cost(node.get("Total Cost"))
        rows = _integer(node.get("Plan Rows"), 2**63 - 1)
        width = _integer(node.get("Plan Width"), 2**31 - 1)
        max_rows = max(max_rows, rows)
        max_volume = max(max_volume, rows * width)
        depth = max(depth, level)
        children = node.get("Plans", [])
        if not isinstance(children, list) or len(children) > _MAX_NODES:
            raise ExplainRejected("invalid_children")
        if count + len(queue) + len(children) > _MAX_NODES:
            raise ExplainRejected("plan_budget")
        for child in children:
            if not isinstance(child, dict):
                raise ExplainRejected("invalid_children")
            queue.append((child, level + 1))
    return ExplainEstimate(total_cost, max_rows, max_volume, count, depth)


def assess_postgres_explain(
    raw: bytes, *, policy: EstimatePolicy | None = None
) -> ExplainAssessment:
    """Assess untrusted plain-EXPLAIN estimates, never approve or execute SQL."""
    limits = policy if policy is not None else EstimatePolicy()
    estimate = _estimate(raw)
    disposition, reasons = classify_explain_estimate(estimate, limits)
    return ExplainAssessment(
        disposition, reasons, estimate, limits, hashlib.sha256(raw).hexdigest()
    )


def classify_explain_estimate(
    estimate: ExplainEstimate, limits: EstimatePolicy
) -> tuple[EstimateDisposition, tuple[EstimateReason, ...]]:
    """Validate and classify extracted estimates; not proof of an observed source plan."""
    limits.__post_init__()
    if type(estimate.total_cost) is not Decimal:
        raise ExplainRejected("invalid_cost_estimate")
    _cost(estimate.total_cost)
    _integer(estimate.max_node_rows, 2**63 - 1)
    _integer(estimate.max_row_volume_bytes, (2**63 - 1) * (2**31 - 1))
    if (
        not 1 <= _integer(estimate.node_count, _MAX_NODES)
        or not 1 <= _integer(estimate.depth, _MAX_DEPTH) <= estimate.node_count
    ):
        raise ExplainRejected("plan_budget")
    reasons: list[EstimateReason] = []
    hard_exceeded = False
    for observed, soft, hard, soft_reason, hard_reason in (
        (
            estimate.total_cost,
            limits.soft_total_cost,
            limits.hard_total_cost,
            EstimateReason.COST_SOFT,
            EstimateReason.COST_HARD,
        ),
        (
            estimate.max_node_rows,
            limits.soft_node_rows,
            limits.hard_node_rows,
            EstimateReason.ROWS_SOFT,
            EstimateReason.ROWS_HARD,
        ),
        (
            estimate.max_row_volume_bytes,
            limits.soft_row_volume_bytes,
            limits.hard_row_volume_bytes,
            EstimateReason.VOLUME_SOFT,
            EstimateReason.VOLUME_HARD,
        ),
    ):
        if observed > hard:
            reasons.append(hard_reason)
            hard_exceeded = True
        elif observed > soft:
            reasons.append(soft_reason)
    disposition = (
        EstimateDisposition.REJECTED
        if hard_exceeded
        else EstimateDisposition.REVIEW
        if reasons
        else EstimateDisposition.WITHIN_ESTIMATE
    )
    return disposition, tuple(reasons)
