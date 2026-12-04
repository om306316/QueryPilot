from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal, localcontext
from fractions import Fraction

import pytest

from ai_engine.analytics.ledger import (
    InvalidDemoLedger,
    LedgerPayment,
    LedgerTotals,
    PaymentStatus,
    summarize_payments,
)

START = datetime(2026, 3, 1, tzinfo=UTC)
END = datetime(2026, 4, 1, tzinfo=UTC)


def payment(
    payment_id: int,
    order_id: int,
    amount: str,
    status: PaymentStatus = PaymentStatus.CAPTURED,
    at: datetime = START,
) -> LedgerPayment:
    return LedgerPayment(payment_id, order_id, at, status, Decimal(amount))


def test_ledger_recognition_prevents_payment_multiplicity_and_refund_denominator_fanout() -> None:
    payments = (
        payment(1, 10, "60"),
        payment(2, 10, "40"),
        payment(3, 20, "50"),
        payment(4, 10, "25", PaymentStatus.REFUNDED),
        payment(5, 99, "500", PaymentStatus.FAILED),
        payment(6, 99, "500", PaymentStatus.PENDING),
        payment(7, 30, "10", PaymentStatus.REFUNDED),
    )
    assert summarize_payments(payments, start=START, end=END) == LedgerTotals(
        Decimal("150.00"),
        Decimal("35.00"),
        Decimal("115.00"),
        2,
        Fraction(75),
    )


def test_recognition_uses_half_open_utc_instants_not_naive_wall_clock_dates() -> None:
    eastern_offset = timezone(timedelta(hours=-5))
    payments = (
        payment(1, 1, "1", at=START - timedelta(microseconds=1)),
        payment(2, 2, "2", at=START),
        payment(3, 3, "3", at=END - timedelta(microseconds=1)),
        payment(4, 4, "4", at=END),
        payment(5, 5, "5", at=START.astimezone(eastern_offset)),
    )
    assert summarize_payments(payments, start=START, end=END).captured_usd == Decimal("10")
    assert summarize_payments(
        payments,
        start=START.astimezone(eastern_offset),
        end=END.astimezone(eastern_offset),
    ) == summarize_payments(payments, start=START, end=END)


def test_refund_only_period_has_negative_net_and_undefined_average_not_zero() -> None:
    actual = summarize_payments(
        (payment(1, 1, "0.01", PaymentStatus.REFUNDED),),
        start=START,
        end=END,
    )
    assert actual == LedgerTotals(Decimal("0.00"), Decimal("0.01"), Decimal("-0.01"), 0, None)
    assert summarize_payments((), start=START, end=END).average_order_value_usd is None


def test_averages_and_large_totals_preserve_exact_values_under_low_decimal_precision() -> None:
    payments = (
        payment(1, 1, "1"),
        payment(2, 2, "0"),
        payment(3, 3, "0"),
    )
    with localcontext() as context:
        context.prec = 2
        assert summarize_payments(
            payments, start=START, end=END
        ).average_order_value_usd == Fraction(1, 3)
        total = summarize_payments(
            (
                payment(1, 1, "9999999999999999.99"),
                payment(2, 2, "9999999999999999.99"),
            ),
            start=START,
            end=END,
        )
        assert total.captured_usd == Decimal("19999999999999999.98")


def test_duplicate_payment_ids_are_rejected_even_when_outside_the_period() -> None:
    item = payment(1, 1, "1", at=START - timedelta(days=1))
    with pytest.raises(InvalidDemoLedger):
        summarize_payments((item, item), start=START, end=END)


@pytest.mark.parametrize(
    "item",
    [
        payment(0, 1, "1"),
        payment(1, 0, "1"),
        payment(1, 1, "-1"),
        payment(1, 1, "NaN"),
        payment(1, 1, "0.001"),
        payment(1, 1, "0", PaymentStatus.REFUNDED),
        payment(1, 1, "1", at=datetime(2026, 3, 1)),
    ],
)
def test_malformed_records_are_not_silently_discarded(item: LedgerPayment) -> None:
    with pytest.raises(InvalidDemoLedger):
        summarize_payments((item,), start=START, end=END)


@pytest.mark.parametrize(
    "start,end",
    [
        (START, START),
        (END, START),
        (START.replace(tzinfo=None), END),
        (datetime.min.replace(tzinfo=timezone(timedelta(hours=1))), END),
        (START, datetime.max.replace(tzinfo=timezone(-timedelta(hours=1)))),
    ],
)
def test_periods_must_be_explicit_aware_and_nonempty(start: datetime, end: datetime) -> None:
    with pytest.raises(InvalidDemoLedger):
        summarize_payments((), start=start, end=end)


def test_exact_ten_thousand_payment_limit_is_enforced_without_truncation() -> None:
    payments = tuple(payment(index, 1, "0") for index in range(1, 10_001))
    assert summarize_payments(payments, start=START, end=END).captured_order_count == 1
    with pytest.raises(InvalidDemoLedger):
        summarize_payments((*payments, payment(10_001, 1, "0")), start=START, end=END)
