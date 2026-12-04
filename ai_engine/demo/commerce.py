import hashlib
import json
from dataclasses import asdict, dataclass
from datetime import UTC, date, datetime
from decimal import Decimal
from typing import Literal

from ai_engine.analytics.ledger import PaymentStatus

GENERATOR_VERSION = "commerce-v1"
REFERENCE_CLOCK = datetime(2026, 4, 1, tzinfo=UTC)
DEFAULT_SEED = 1729
_REGIONS = ("North America", "Europe", "Asia Pacific", "Latin America")
_MONTHLY_CAPTURES = (80, 90, 100, 95, 105, 110, 115, 110, 100, 105, 120, 140, 100, 100, 84)


@dataclass(frozen=True)
class Customer:
    customer_id: int
    name: str
    email: str
    region: str
    signup_date: date
    customer_segment: str | None


@dataclass(frozen=True)
class Product:
    product_id: int
    product_name: str
    category: str
    price: Decimal
    cost: Decimal


@dataclass(frozen=True)
class Order:
    order_id: int
    customer_id: int
    order_date: datetime
    status: Literal["completed", "canceled", "payment_failed", "pending"]
    region: str


@dataclass(frozen=True)
class OrderItem:
    item_id: int
    order_id: int
    product_id: int
    quantity: int
    unit_price: Decimal
    discount: Decimal


@dataclass(frozen=True)
class Payment:
    payment_id: int
    order_id: int
    payment_date: datetime
    payment_status: PaymentStatus
    payment_method: str
    amount: Decimal


@dataclass(frozen=True)
class CommerceFixture:
    generator_version: str
    seed: int
    reference_clock: datetime
    timezone: str
    currency: str
    customers: tuple[Customer, ...]
    products: tuple[Product, ...]
    orders: tuple[Order, ...]
    order_items: tuple[OrderItem, ...]
    payments: tuple[Payment, ...]


@dataclass(frozen=True)
class Anomaly:
    code: str
    metric: str
    baseline_start: str
    comparison_start: str
    comparison_end: str
    baseline_usd: str
    comparison_usd: str
    explanation: str


@dataclass(frozen=True)
class FixtureManifest:
    generator_version: str
    seed: int
    reference_clock: datetime
    timezone: str
    currency: str
    content_sha256: str
    row_counts: tuple[tuple[str, int], ...]
    anomalies: tuple[Anomaly, ...]


def _json_value(value: object) -> str:
    if isinstance(value, Decimal):
        return format(value, "f")
    if isinstance(value, date):
        return value.isoformat()
    raise TypeError("Unsupported synthetic fixture serialization.")


def fixture_json(fixture: CommerceFixture | FixtureManifest) -> str:
    return json.dumps(
        asdict(fixture),
        default=_json_value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )


def manifest_for(fixture: CommerceFixture) -> FixtureManifest:
    return FixtureManifest(
        fixture.generator_version,
        fixture.seed,
        fixture.reference_clock,
        fixture.timezone,
        fixture.currency,
        hashlib.sha256(fixture_json(fixture).encode("ascii")).hexdigest(),
        (
            ("customers", len(fixture.customers)),
            ("products", len(fixture.products)),
            ("orders", len(fixture.orders)),
            ("order_items", len(fixture.order_items)),
            ("payments", len(fixture.payments)),
        ),
        (
            Anomaly(
                "march-captured-revenue-decline",
                "captured_revenue_usd",
                "2026-02-01T00:00:00+00:00",
                "2026-03-01T00:00:00+00:00",
                "2026-04-01T00:00:00+00:00",
                "10000.00",
                "8500.00",
                "Injected 15% capture decline: Latin America has 15 fewer USD 100 captured orders. "
                "This is a synthetic volume decomposition, not evidence of real-world causality. "
                "Net revenue has a different percentage because refund recognition differs.",
            ),
            Anomaly(
                "cross-period-refund",
                "refunded_usd",
                "2026-02-01T00:00:00+00:00",
                "2026-03-01T00:00:00+00:00",
                "2026-04-01T00:00:00+00:00",
                "80.00",
                "120.00",
                "One positive USD 20 refund for a February capture is recognized on March 2. "
                "Calendar-month refunds and order-cohort refund rates are different metrics.",
            ),
        ),
    )


def generate_commerce(seed: int = DEFAULT_SEED) -> CommerceFixture:
    """Bounded, deterministic data with no PRNG-version, clock, locale or float dependency."""
    if type(seed) is not int or not 0 <= seed <= 2**32 - 1:
        raise ValueError("Synthetic fixture seed must be an unsigned 32-bit integer.")
    acquisition_months = ((2025, 11), (2025, 12), (2026, 1), (2026, 2), (2026, 3))

    def signup_date(customer_id: int) -> date:
        year, month = (
            (2024, 1 + customer_id % 12)
            if customer_id <= 240
            else acquisition_months[customer_id % 5]
        )
        return date(year, month, 1 + customer_id % 28)

    customers = tuple(
        Customer(
            customer_id,
            f"Synthetic customer {customer_id:04d}",
            f"customer{customer_id:04d}@example.invalid",
            _REGIONS[(customer_id - 1) % 4],
            signup_date(customer_id),
            None
            if customer_id % 17 == 0
            else ("Consumer", "Business", "Enterprise")[customer_id % 3],
        )
        for customer_id in range(1, 301)
    )
    products = tuple(
        Product(
            product_id,
            f"Synthetic product {product_id:03d}",
            ("Hardware", "Software", "Services", "Accessories")[(product_id - 1) % 4],
            Decimal(f"{50 + product_id % 6 * 25}.00"),
            Decimal(f"{10 + product_id}.00"),
        )
        for product_id in range(1, 25)
    )
    orders: list[Order] = []
    items: list[OrderItem] = []
    payments: list[Payment] = []

    def add_payment(
        order_id: int, recognized: datetime, status: PaymentStatus, amount: str
    ) -> None:
        payments.append(
            Payment(
                len(payments) + 1,
                order_id,
                recognized,
                status,
                ("card", "bank_transfer", "wallet")[order_id % 3],
                Decimal(amount),
            )
        )

    def add_order(
        year: int,
        month: int,
        index: int,
        region: str,
        status: Literal["completed", "canceled", "payment_failed", "pending"],
        *,
        free: bool = False,
    ) -> int:
        order_id = len(orders) + 1
        orders.append(
            Order(
                order_id,
                51 + (order_id * 17 + seed) % 190,
                datetime(year, month, 1 + index % 18, 12, tzinfo=UTC),
                status,
                region,
            )
        )
        shapes = (
            ((1, "125.00", "0.2"),),
            ((1, "50.00", "0"), (1, "50.00", "0")),
            ((1, "33.33", "0"), (1, "33.33", "0"), (1, "33.34", "0")),
            ((2, "31.25", "0.2"), (2, "31.25", "0.2")),
        )
        shape = ((1, "0.00", "0"),) if free else shapes[order_id % 4]
        for position, (quantity, price, discount) in enumerate(shape):
            items.append(
                OrderItem(
                    len(items) + 1,
                    order_id,
                    1 + (order_id + seed + position) % 24,
                    quantity,
                    Decimal(price),
                    Decimal(discount),
                )
            )
        return order_id

    for offset, count in enumerate(_MONTHLY_CAPTURES):
        year, month = 2025 + offset // 12, 1 + offset % 12
        counts = (
            (25, 25, 24, 10)
            if offset == 14
            else tuple(count // 4 + (region < count % 4) for region in range(4))
        )
        index = 0
        for region, region_count in zip(_REGIONS, counts, strict=True):
            for _ in range(region_count):
                order_id = add_order(year, month, index, region, "completed")
                recognized = datetime(year, month, 2 + index % 18, 12, tzinfo=UTC)
                if index % 4 == 0:
                    add_payment(order_id, recognized, PaymentStatus.CAPTURED, "60.00")
                    add_payment(order_id, recognized, PaymentStatus.CAPTURED, "40.00")
                else:
                    add_payment(order_id, recognized, PaymentStatus.CAPTURED, "100.00")
                if index < 5:
                    add_payment(
                        order_id,
                        (
                            datetime(2026, 3, 2, 12, tzinfo=UTC)
                            if offset == 13 and index == 4
                            else datetime(year, month, 25, 12, tzinfo=UTC)
                        ),
                        PaymentStatus.REFUNDED,
                        "20.00",
                    )
                index += 1
        for index in range(22):
            status: Literal["completed", "canceled", "payment_failed", "pending"] = (
                "canceled"
                if index < 10
                else "payment_failed"
                if index < 15
                else "pending"
                if index < 20
                else "completed"
            )
            order_id = add_order(year, month, index, _REGIONS[index % 4], status, free=index >= 20)
            if status in ("payment_failed", "pending"):
                add_payment(
                    order_id,
                    datetime(year, month, 2 + index % 18, 12, tzinfo=UTC),
                    PaymentStatus.FAILED if status == "payment_failed" else PaymentStatus.PENDING,
                    "100.00",
                )
    # This boundary order must be recognized in March, not its February order month.
    order_id = add_order(2026, 2, 0, "Asia Pacific", "completed")
    orders[-1] = Order(
        order_id,
        orders[-1].customer_id,
        datetime(2026, 2, 28, 12, tzinfo=UTC),
        "completed",
        "Asia Pacific",
    )
    add_payment(order_id, datetime(2026, 3, 1, tzinfo=UTC), PaymentStatus.CAPTURED, "100.00")
    return CommerceFixture(
        GENERATOR_VERSION,
        seed,
        REFERENCE_CLOCK,
        "UTC",
        "USD",
        customers,
        products,
        tuple(orders),
        tuple(items),
        tuple(payments),
    )
