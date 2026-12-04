from decimal import Decimal, localcontext
from itertools import product

import pytest

from ai_engine.analytics.allocation import (
    InvalidDemoAllocation,
    LineAllocation,
    SaleLine,
    allocate_payment_usd,
    discounted_line_usd,
)


def test_approved_line_formula_uses_historical_price_quantity_discount_and_half_up() -> None:
    assert discounted_line_usd(SaleLine(1, 3, Decimal("0.05"), Decimal("0.5"))) == Decimal("0.08")
    assert discounted_line_usd(SaleLine(1, 2, Decimal("12.50"), Decimal("0.2"))) == Decimal("20.00")
    assert discounted_line_usd(SaleLine(1, 1, Decimal("9.99"), Decimal("1"))) == Decimal("0.00")


def test_largest_remainder_breaks_ties_by_item_id_and_is_independent_of_input_order() -> None:
    lines = tuple(SaleLine(item_id, 1, Decimal("1.00")) for item_id in (3, 1, 2))
    expected = (
        LineAllocation(1, Decimal("0.01")),
        LineAllocation(2, Decimal("0.01")),
        LineAllocation(3, Decimal("0.00")),
    )
    assert allocate_payment_usd(Decimal("0.02"), lines) == expected
    assert allocate_payment_usd(Decimal("0.02"), tuple(reversed(lines))) == expected


def test_discounted_line_weights_not_catalog_prices_or_unrounded_values_drive_allocation() -> None:
    lines = (
        SaleLine(1, 1, Decimal("0.05"), Decimal("0.5")),
        SaleLine(2, 1, Decimal("0.05")),
        SaleLine(3, 1, Decimal("10.00"), Decimal("1")),
    )
    assert allocate_payment_usd(Decimal("0.04"), lines) == (
        LineAllocation(1, Decimal("0.02")),
        LineAllocation(2, Decimal("0.02")),
        LineAllocation(3, Decimal("0.00")),
    )


def test_cent_conservation_for_many_capture_refund_and_zero_weight_combinations() -> None:
    for weights in product(range(4), repeat=3):
        if not any(weights):
            continue
        lines = tuple(
            SaleLine(index + 1, 1, Decimal(weight) / 100) for index, weight in enumerate(weights)
        )
        for cents in range(10):
            amounts = allocate_payment_usd(Decimal(cents) / 100, lines)
            actual = tuple(int(allocation.amount_usd * 100) for allocation in amounts)
            assert sum(actual) == cents
            for value, weight in zip(actual, weights, strict=True):
                assert abs(value * sum(weights) - cents * weight) < sum(weights)
                if weight == 0:
                    assert value == 0


def test_zero_value_orders_allow_only_zero_allocation_and_duplicate_ids_deny() -> None:
    zero = SaleLine(1, 1, Decimal("0"))
    assert allocate_payment_usd(Decimal("0"), (zero,)) == (LineAllocation(1, Decimal("0.00")),)
    with pytest.raises(InvalidDemoAllocation):
        allocate_payment_usd(Decimal("0.01"), (zero,))
    with pytest.raises(InvalidDemoAllocation):
        allocate_payment_usd(Decimal("1"), (zero, zero))
    with pytest.raises(InvalidDemoAllocation):
        allocate_payment_usd(Decimal("1"), ())


@pytest.mark.parametrize(
    "amount",
    [
        Decimal("-0.01"),
        Decimal("0.001"),
        Decimal("NaN"),
        Decimal("Infinity"),
        Decimal("1e1000000"),
        Decimal("1e-1000000"),
        Decimal("10000000000000000"),
    ],
)
def test_unsupported_money_values_fail_explicitly(amount: Decimal) -> None:
    with pytest.raises(InvalidDemoAllocation):
        allocate_payment_usd(amount, (SaleLine(1, 1, Decimal("1")),))


@pytest.mark.parametrize(
    "line",
    [
        SaleLine(0, 1, Decimal("1")),
        SaleLine(True, 1, Decimal("1")),
        SaleLine(1, 0, Decimal("1")),
        SaleLine(1, True, Decimal("1")),
        SaleLine(1, 1_000_001, Decimal("1")),
        SaleLine(1, 1, Decimal("-1")),
        SaleLine(1, 1, Decimal("0.001")),
        SaleLine(1, 1, Decimal("1"), Decimal("-0.1")),
        SaleLine(1, 1, Decimal("1"), Decimal("1.1")),
        SaleLine(1, 1, Decimal("1"), Decimal("NaN")),
        SaleLine(1, 1, Decimal("1"), Decimal("0.0000001")),
        SaleLine(1, 2, Decimal("9999999999999999.99")),
    ],
)
def test_unsupported_lines_are_not_silently_rounded_or_discarded(line: SaleLine) -> None:
    with pytest.raises(InvalidDemoAllocation):
        discounted_line_usd(line)


def test_maximum_money_and_subcent_rounding_are_independent_of_ambient_decimal_context() -> None:
    with localcontext() as context:
        context.prec = 2
        assert discounted_line_usd(SaleLine(1, 1, Decimal("9999999999999999.99"))) == Decimal(
            "9999999999999999.99"
        )
        assert allocate_payment_usd(
            Decimal("9999999999999999.99"),
            (SaleLine(1, 1, Decimal("1")), SaleLine(2, 1, Decimal("1"))),
        ) == (
            LineAllocation(1, Decimal("5000000000000000.00")),
            LineAllocation(2, Decimal("4999999999999999.99")),
        )


def test_allocation_has_an_exact_thousand_line_bound() -> None:
    lines = tuple(SaleLine(index, 1, Decimal("1")) for index in range(1, 1002))
    assert len(allocate_payment_usd(Decimal("1"), lines[:1000])) == 1000
    with pytest.raises(InvalidDemoAllocation):
        allocate_payment_usd(Decimal("1"), lines)
