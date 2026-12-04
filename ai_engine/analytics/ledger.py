from dataclasses import dataclass
from datetime import UTC, datetime
from decimal import Decimal
from enum import StrEnum
from fractions import Fraction

from ai_engine.analytics.allocation import InvalidDemoAllocation, _cents, _positive_integer, _usd


class InvalidDemoLedger(ValueError):
    def __init__(self) -> None:
        super().__init__("Unsupported demo payment ledger or recognition period.")


class PaymentStatus(StrEnum):
    CAPTURED = "captured"
    REFUNDED = "refunded"
    FAILED = "failed"
    PENDING = "pending"


@dataclass(frozen=True)
class LedgerPayment:
    payment_id: int
    order_id: int
    recognized_at: datetime
    status: PaymentStatus
    amount_usd: Decimal


@dataclass(frozen=True)
class LedgerTotals:
    captured_usd: Decimal
    refunded_usd: Decimal
    net_revenue_usd: Decimal
    captured_order_count: int
    average_order_value_usd: Fraction | None


def _instant(value: datetime) -> datetime:
    try:
        if not isinstance(value, datetime) or value.utcoffset() is None:
            raise InvalidDemoLedger()
        return value.astimezone(UTC)
    except (OverflowError, ValueError):
        raise InvalidDemoLedger() from None


def summarize_payments(
    payments: tuple[LedgerPayment, ...],
    *,
    start: datetime,
    end: datetime,
) -> LedgerTotals:
    """Approved demo USD recognition on complete ledger rows, never a joined/fan-out result."""
    start_utc, end_utc = _instant(start), _instant(end)
    if start_utc >= end_utc or len(payments) > 10_000:
        raise InvalidDemoLedger()
    seen: set[int] = set()
    captured_orders: set[int] = set()
    captured, refunded = 0, 0
    try:
        for payment in payments:
            _positive_integer(payment.payment_id, 2**63 - 1)
            _positive_integer(payment.order_id, 2**63 - 1)
            if payment.payment_id in seen or payment.status not in PaymentStatus:
                raise InvalidDemoLedger()
            seen.add(payment.payment_id)
            recognized_at = _instant(payment.recognized_at)
            amount = _cents(payment.amount_usd)
            if payment.status == PaymentStatus.REFUNDED and amount == 0:
                raise InvalidDemoLedger()
            if not start_utc <= recognized_at < end_utc:
                continue
            if payment.status == PaymentStatus.CAPTURED:
                captured += amount
                captured_orders.add(payment.order_id)
            elif payment.status == PaymentStatus.REFUNDED:
                refunded += amount
    except InvalidDemoAllocation:
        raise InvalidDemoLedger() from None
    count = len(captured_orders)
    return LedgerTotals(
        _usd(captured),
        _usd(refunded),
        _usd(captured - refunded),
        count,
        Fraction(captured, 100 * count) if count else None,
    )
