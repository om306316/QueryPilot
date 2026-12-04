from dataclasses import dataclass
from decimal import Decimal
from fractions import Fraction

_MAX_CENTS = 10**18 - 1


class InvalidDemoAllocation(ValueError):
    def __init__(self) -> None:
        super().__init__("Unsupported demo payment or line allocation.")


@dataclass(frozen=True)
class SaleLine:
    item_id: int
    quantity: int
    unit_price_usd: Decimal
    discount: Decimal = Decimal("0")


@dataclass(frozen=True)
class LineAllocation:
    item_id: int
    amount_usd: Decimal


def _ratio(value: Decimal, maximum: Decimal) -> Fraction:
    if not isinstance(value, Decimal) or not value.is_finite() or not 0 <= value <= maximum:
        raise InvalidDemoAllocation()
    exponent = value.as_tuple().exponent
    if not isinstance(exponent, int) or not -6 <= exponent <= 18:
        raise InvalidDemoAllocation()
    return Fraction(value)


def _cents(value: Decimal) -> int:
    ratio = _ratio(value, Decimal("9999999999999999.99")) * 100
    if ratio.denominator != 1:
        raise InvalidDemoAllocation()
    return ratio.numerator


def _usd(cents: int) -> Decimal:
    magnitude = abs(cents)
    return Decimal(f"{'-' if cents < 0 else ''}{magnitude // 100}.{magnitude % 100:02d}")


def _positive_integer(value: int, maximum: int) -> None:
    if type(value) is not int or not 1 <= value <= maximum:
        raise InvalidDemoAllocation()


def _line_cents(line: SaleLine) -> int:
    _positive_integer(line.item_id, 2**63 - 1)
    _positive_integer(line.quantity, 1_000_000)
    discount = _ratio(line.discount, Decimal("1"))
    exact = _cents(line.unit_price_usd) * line.quantity * (1 - discount)
    cents, remainder = divmod(exact.numerator, exact.denominator)
    if remainder * 2 >= exact.denominator:
        cents += 1
    if cents > _MAX_CENTS:
        raise InvalidDemoAllocation()
    return cents


def discounted_line_usd(line: SaleLine) -> Decimal:
    """Approved demo line value, rounded half-up to cents without Decimal context drift."""
    return _usd(_line_cents(line))


def allocate_payment_usd(
    amount: Decimal, lines: tuple[SaleLine, ...]
) -> tuple[LineAllocation, ...]:
    """Allocate a positive capture/refund magnitude; ledger status/sign is handled separately."""
    if not 1 <= len(lines) <= 1000:
        raise InvalidDemoAllocation()
    amount_cents = _cents(amount)
    weights = {line.item_id: _line_cents(line) for line in lines}
    if len(weights) != len(lines):
        raise InvalidDemoAllocation()
    total = sum(weights.values())
    if total == 0:
        if amount_cents != 0:
            raise InvalidDemoAllocation()
        return tuple(LineAllocation(item_id, _usd(0)) for item_id in sorted(weights))
    portions = {
        item_id: divmod(amount_cents * weight, total) for item_id, weight in weights.items()
    }
    remaining = amount_cents - sum(whole for whole, _ in portions.values())
    extras = set(sorted(portions, key=lambda item_id: (-portions[item_id][1], item_id))[:remaining])
    return tuple(
        LineAllocation(item_id, _usd(portions[item_id][0] + (item_id in extras)))
        for item_id in sorted(portions)
    )
