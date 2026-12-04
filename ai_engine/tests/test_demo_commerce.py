import json
from collections import defaultdict
from datetime import UTC, datetime
from decimal import Decimal, localcontext
from fractions import Fraction

import pytest

from ai_engine.analytics.allocation import SaleLine, allocate_payment_usd, discounted_line_usd
from ai_engine.analytics.ledger import LedgerPayment, PaymentStatus, summarize_payments
from ai_engine.demo.commerce import (
    CommerceFixture,
    fixture_json,
    generate_commerce,
    manifest_for,
)


@pytest.fixture(scope="module")
def commerce() -> CommerceFixture:
    return generate_commerce()


def test_fixture_is_reproducible_and_seeded_without_ambient_decimal_context(
    commerce: CommerceFixture,
) -> None:
    with localcontext() as context:
        context.prec = 2
        repeated = generate_commerce()
    assert repeated == commerce
    assert fixture_json(repeated) == fixture_json(commerce)
    assert manifest_for(repeated) == manifest_for(commerce)
    assert manifest_for(commerce).content_sha256 == (
        "ddf568140f440be664ff4e74e7f81f256341021362325426b4ec64a54f6ab1a6"
    ), "Changing released fixture rows requires a new generator version."
    varied = generate_commerce(commerce.seed + 1)
    assert varied.customers == commerce.customers
    assert varied.orders != commerce.orders and varied.order_items != commerce.order_items
    assert manifest_for(varied).content_sha256 != manifest_for(commerce).content_sha256
    payload = json.loads(fixture_json(commerce))
    assert payload["products"][0]["price"] == "75.00"
    assert payload["reference_clock"] == "2026-04-01T00:00:00+00:00"


@pytest.mark.parametrize("seed", [True, -1, 2**32, 1.5, "1729", None])
def test_seed_rejects_unsupported_inputs(seed: object) -> None:
    with pytest.raises(ValueError, match="unsigned 32-bit"):
        generate_commerce(seed)  # type: ignore[arg-type]


def test_fixture_relationships_synthetic_identities_and_temporal_invariants(
    commerce: CommerceFixture,
) -> None:
    customers = {row.customer_id: row for row in commerce.customers}
    products = {row.product_id: row for row in commerce.products}
    orders = {row.order_id: row for row in commerce.orders}
    assert len(customers) == len(commerce.customers) == 300
    assert len(products) == len(commerce.products) == 24
    assert len(orders) == len(commerce.orders)
    assert len({row.item_id for row in commerce.order_items}) == len(commerce.order_items)
    assert len({row.payment_id for row in commerce.payments}) == len(commerce.payments)
    assert all(row.email.endswith("@example.invalid") for row in commerce.customers)
    assert all(row.name.startswith("Synthetic customer ") for row in commerce.customers)
    assert len({row.region for row in commerce.orders}) == 4
    assert {row.customer_segment for row in commerce.customers} == {
        None,
        "Consumer",
        "Business",
        "Enterprise",
    }
    for order in commerce.orders:
        assert customers[order.customer_id].signup_date <= order.order_date.date()
        assert order.order_date < commerce.reference_clock
    for item in commerce.order_items:
        assert item.order_id in orders and item.product_id in products
        assert item.quantity > 0 and item.unit_price >= 0 and 0 <= item.discount <= 1
    for payment in commerce.payments:
        assert (
            orders[payment.order_id].order_date <= payment.payment_date < commerce.reference_clock
        )
        assert payment.amount > 0
    assert any(item.unit_price != products[item.product_id].price for item in commerce.order_items)


def test_complete_order_values_capture_multiplicity_and_zero_uncaptured_orders(
    commerce: CommerceFixture,
) -> None:
    lines: dict[int, list[SaleLine]] = defaultdict(list)
    events: dict[int, list[LedgerPayment]] = defaultdict(list)
    for item in commerce.order_items:
        lines[item.order_id].append(
            SaleLine(item.item_id, item.quantity, item.unit_price, item.discount)
        )
    for payment in commerce.payments:
        events[payment.order_id].append(
            LedgerPayment(
                payment.payment_id,
                payment.order_id,
                payment.payment_date,
                payment.payment_status,
                payment.amount,
            )
        )
    multiple = 0
    free = 0
    for order in commerce.orders:
        value = sum((discounted_line_usd(line) for line in lines[order.order_id]), Decimal(0))
        captured = [row for row in events[order.order_id] if row.status == PaymentStatus.CAPTURED]
        if captured:
            assert (
                value == sum((row.amount_usd for row in captured), Decimal(0)) == Decimal("100.00")
            )
            multiple += len(captured) > 1
        if value == 0:
            free += 1
            assert not events[order.order_id]
        if order.status == "canceled":
            assert not events[order.order_id]
    assert free == 30 and multiple > 300
    thirds = next(value for value in lines.values() if len(value) == 3)
    assert [row.amount_usd for row in allocate_payment_usd(Decimal("20.00"), tuple(thirds))] == [
        Decimal("6.67"),
        Decimal("6.66"),
        Decimal("6.67"),
    ]


def test_frozen_recognition_goldens_distinguish_capture_net_order_date_and_cohort(
    commerce: CommerceFixture,
) -> None:
    events = tuple(
        LedgerPayment(
            row.payment_id, row.order_id, row.payment_date, row.payment_status, row.amount
        )
        for row in commerce.payments
    )
    february = summarize_payments(
        events, start=datetime(2026, 2, 1, tzinfo=UTC), end=datetime(2026, 3, 1, tzinfo=UTC)
    )
    march = summarize_payments(
        events, start=datetime(2026, 3, 1, tzinfo=UTC), end=commerce.reference_clock
    )
    assert (february.captured_usd, march.captured_usd) == (Decimal("10000"), Decimal("8500"))
    assert (february.net_revenue_usd, march.net_revenue_usd) == (Decimal("9920"), Decimal("8380"))
    assert (february.captured_order_count, march.captured_order_count) == (100, 85)
    assert february.average_order_value_usd == march.average_order_value_usd == Fraction(100)
    assert (february.captured_usd - march.captured_usd) / february.captured_usd == Decimal("0.15")
    orders = {row.order_id: row for row in commerce.orders}
    late_refunds = [
        row
        for row in commerce.payments
        if row.payment_status == PaymentStatus.REFUNDED
        and row.payment_date.month != orders[row.order_id].order_date.month
    ]
    assert len(late_refunds) == 1
    assert late_refunds[0].payment_date == datetime(2026, 3, 2, 12, tzinfo=UTC)
    assert late_refunds[0].amount == Decimal("20.00")
    captured_customers = {
        orders[row.order_id].customer_id
        for row in commerce.payments
        if row.payment_status == PaymentStatus.CAPTURED
    }
    assert not captured_customers.intersection(range(1, 51))
    assert not captured_customers.intersection(range(241, 301))
