import re
import sqlite3
from contextlib import closing
from decimal import Decimal
from functools import lru_cache
from time import perf_counter
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlglot import exp, parse_one

from ai_engine.demo.commerce import (
    CommerceFixture,
    FixtureManifest,
    generate_commerce,
    manifest_for,
)

Metric = Literal["captured", "net"]
_TABLES = frozenset({"customers", "orders", "payments", "products", "order_items"})
_SCHEMA = """
ATTACH DATABASE ':memory:' AS commerce;
CREATE TABLE commerce.customers(customer_id INTEGER, region TEXT, signup_date TEXT);
CREATE TABLE commerce.orders(
    order_id INTEGER, customer_id INTEGER, order_date TEXT, status TEXT, region TEXT);
CREATE TABLE commerce.payments(
    payment_id INTEGER, order_id INTEGER, payment_date TEXT,
    payment_status TEXT, amount_cents INTEGER);
CREATE TABLE commerce.products(product_id INTEGER, product_name TEXT, category TEXT);
CREATE TABLE commerce.order_items(order_id INTEGER, product_id INTEGER, quantity INTEGER);
"""
PROMPTS = (
    "Why did captured revenue decline last month?",
    "Show the monthly net revenue trend",
    "Break down captured revenue by region",
    "How much was refunded each month?",
    "How many customers are in each region?",
    "What are the top selling products?",
)


class DemoQuestion(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    question: str = Field(min_length=3, max_length=500)
    metric: Metric = "captured"


class DemoQuery(BaseModel):
    label: str
    sql: str
    parameters: dict[str, str]
    columns: list[str]
    rows: list[dict[str, str | int | None]]


class DemoChart(BaseModel):
    kind: Literal["bar", "line"]
    x: str
    y: str
    unit: Literal["USD cents", "count"]


class DemoAnalysis(BaseModel):
    mode: Literal["synthetic_showcase"] = "synthetic_showcase"
    planner: Literal["curated deterministic planner"] = "curated deterministic planner"
    question: str
    status: Literal["answered", "needs_clarification"]
    answer: str
    metric: str
    queries: list[DemoQuery] = Field(default_factory=list)
    chart: DemoChart | None = None
    caveats: list[str] = Field(default_factory=list)
    elapsed_ms: float
    dataset_sha256: str
    reference_clock: str


class DemoCatalog(BaseModel):
    mode: Literal["synthetic_showcase"] = "synthetic_showcase"
    name: str = "Synthetic commerce"
    dialect: Literal["sqlite"] = "sqlite"
    planner: str = "Curated deterministic planner; no LLM or API key"
    reference_clock: str
    dataset_sha256: str
    tables: dict[str, list[str]]
    row_counts: dict[str, int]
    prompts: list[str]
    captured_revenue_cents: int
    net_revenue_cents: int
    customers: int


@lru_cache(maxsize=1)
def _fixture() -> CommerceFixture:
    return generate_commerce()


@lru_cache(maxsize=1)
def _manifest() -> FixtureManifest:
    return manifest_for(_fixture())


def _intent(question: str) -> str | None:
    normalized = re.sub(r"\s+", " ", question.lower()).strip(" .?!")
    revenue = r"(?:(?:captured|net) )?revenue"
    patterns = {
        "comparison": (
            rf"(?:(?:why did|compare|show|what happened to) (?:our )?)?{revenue}"
            r"(?: (?:decline|drop|change))?"
            r"(?: last month(?: (?:compared to|versus) (?:the )?previous month)?)?"
        ),
        "trend": (
            rf"(?:(?:show|show me) (?:the )?)?(?:monthly {revenue}(?: trend)?"
            rf"|{revenue} (?:trend|over time))"
        ),
        "regions": rf"(?:(?:break down|show|show me) )?{revenue} by region",
        "refunds": (
            r"(?:how much was refunded each month|(?:(?:show|show me) (?:the )?)?"
            r"(?:monthly refunds|refund trend|refunds by month))"
        ),
        "customers": (
            r"(?:how many customers are in each region|(?:(?:show|show me) (?:the )?)?"
            r"customer(?:s)? (?:counts? )?by region)"
        ),
        "products": r"(?:(?:what are|show|show me) (?:the )?)?top (?:selling )?products",
    }
    return next(
        (name for name, pattern in patterns.items() if re.fullmatch(pattern, normalized)), None
    )


def _database() -> sqlite3.Connection:
    fixture = _fixture()
    connection = sqlite3.connect(":memory:", isolation_level=None)
    try:
        connection.executescript(_SCHEMA)
        connection.executemany(
            "INSERT INTO commerce.customers VALUES (?,?,?)",
            [
                (row.customer_id, row.region, row.signup_date.isoformat())
                for row in fixture.customers
            ],
        )
        connection.executemany(
            "INSERT INTO commerce.orders VALUES (?,?,?,?,?)",
            [
                (row.order_id, row.customer_id, row.order_date.isoformat(), row.status, row.region)
                for row in fixture.orders
            ],
        )
        connection.executemany(
            "INSERT INTO commerce.payments VALUES (?,?,?,?,?)",
            [
                (
                    row.payment_id,
                    row.order_id,
                    row.payment_date.isoformat(),
                    row.payment_status.value,
                    int(row.amount * 100),
                )
                for row in fixture.payments
            ],
        )
        connection.executemany(
            "INSERT INTO commerce.products VALUES (?,?,?)",
            [(row.product_id, row.product_name, row.category) for row in fixture.products],
        )
        connection.executemany(
            "INSERT INTO commerce.order_items VALUES (?,?,?)",
            [(row.order_id, row.product_id, row.quantity) for row in fixture.order_items],
        )
        connection.execute("PRAGMA query_only=ON")
        connection.row_factory = sqlite3.Row
        return connection
    except sqlite3.Error:
        connection.close()
        raise


def _read_only(
    action: int, first: str | None, second: str | None, database: str | None, trigger: str | None
) -> int:
    if action == sqlite3.SQLITE_SELECT:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_READ and database == "commerce" and first in _TABLES:
        return sqlite3.SQLITE_OK
    if action == sqlite3.SQLITE_FUNCTION and second in {"sum", "count", "substr", "coalesce"}:
        return sqlite3.SQLITE_OK
    return sqlite3.SQLITE_DENY


def _query(
    connection: sqlite3.Connection, label: str, sql: str, parameters: dict[str, str]
) -> DemoQuery:
    statement = parse_one(sql, read="sqlite")
    if not isinstance(statement, exp.Select) or any(
        table.db != "commerce" or table.name not in _TABLES
        for table in statement.find_all(exp.Table)
    ):
        raise ValueError("Unsupported curated demo statement")
    connection.set_authorizer(_read_only)
    cursor = connection.execute(sql, parameters)
    rows = cursor.fetchmany(25)
    if len(rows) > 24:
        raise ValueError("Demo result exceeded its bounded recipe")
    return DemoQuery(
        label=label,
        sql=sql,
        parameters=parameters,
        columns=[column[0] for column in cursor.description],
        rows=[dict(row) for row in rows],
    )


def _amount(metric: str) -> str:
    if metric == "refunded":
        return "CASE WHEN p.payment_status='refunded' THEN p.amount_cents ELSE 0 END"
    if metric == "net":
        return (
            "CASE WHEN p.payment_status='captured' THEN p.amount_cents "
            "WHEN p.payment_status='refunded' THEN -p.amount_cents ELSE 0 END"
        )
    if metric == "captured":
        return "CASE WHEN p.payment_status='captured' THEN p.amount_cents ELSE 0 END"
    raise ValueError("Unsupported demo revenue definition")


def _monthly(connection: sqlite3.Connection, metric: str, start: str) -> DemoQuery:
    return _query(
        connection,
        "Monthly recognized payments",
        f"""
SELECT substr(p.payment_date,1,7) AS month,
       SUM({_amount(metric)}) AS value_cents
FROM commerce.payments p
WHERE p.payment_date >= :start AND p.payment_date < :end
GROUP BY substr(p.payment_date,1,7)
ORDER BY month
LIMIT 24
""".strip(),
        {"start": start, "end": "2026-04-01T00:00:00+00:00"},
    )


def _regions(connection: sqlite3.Connection, metric: str) -> DemoQuery:
    return _query(
        connection,
        "Regional contribution comparison",
        f"""
SELECT o.region,
       SUM(CASE WHEN p.payment_date < :comparison
           THEN {_amount(metric)} ELSE 0 END) AS previous_cents,
       SUM(CASE WHEN p.payment_date >= :comparison
           THEN {_amount(metric)} ELSE 0 END) AS current_cents
FROM commerce.payments p
JOIN commerce.orders o ON o.order_id=p.order_id
WHERE p.payment_date >= :start AND p.payment_date < :end
GROUP BY o.region
ORDER BY current_cents-previous_cents, o.region
LIMIT 24
""".strip(),
        {
            "start": "2026-02-01T00:00:00+00:00",
            "comparison": "2026-03-01T00:00:00+00:00",
            "end": "2026-04-01T00:00:00+00:00",
        },
    )


def catalog() -> DemoCatalog:
    fixture = _fixture()
    with closing(_database()) as connection:
        tables = {
            name: [row["name"] for row in connection.execute(f"PRAGMA commerce.table_info({name})")]
            for name in sorted(_TABLES)
        }
        captures = _monthly(connection, "captured", "2026-03-01T00:00:00+00:00")
        net = _monthly(connection, "net", "2026-03-01T00:00:00+00:00")
    return DemoCatalog(
        reference_clock=fixture.reference_clock.isoformat(),
        dataset_sha256=_manifest().content_sha256,
        tables=tables,
        row_counts=dict(_manifest().row_counts),
        prompts=list(PROMPTS),
        captured_revenue_cents=int(str(captures.rows[0]["value_cents"])),
        net_revenue_cents=int(str(net.rows[0]["value_cents"])),
        customers=len(fixture.customers),
    )


def analyze(request: DemoQuestion) -> DemoAnalysis:
    started = perf_counter()
    question = request.question.lower()
    metric = (
        "net"
        if "net revenue" in question
        else "captured"
        if "captured revenue" in question
        else request.metric
    )
    result = DemoAnalysis(
        question=request.question,
        status="needs_clarification",
        answer=(
            "Choose a supported synthetic question: revenue comparison/trend, "
            "regional revenue, refunds, customer counts or top product units."
        ),
        metric=metric,
        elapsed_ms=0,
        dataset_sha256=_manifest().content_sha256,
        reference_clock=_fixture().reference_clock.isoformat(),
        caveats=[
            "Synthetic data only; no customer database or LLM is connected.",
            "Demo clock is fixed at 1 April 2026 UTC. Last month means March 2026.",
            "Revenue uses payment date in USD; net subtracts refunds. "
            "SQL amounts are integer cents.",
            "Contributions describe this fixture, not proof of business causality.",
        ],
    )
    intent = _intent(question)
    if intent is None:
        result.answer = (
            "This demo supports curated aggregate read-only questions over the fixed demo "
            "period, not custom SQL, filters, personal details, forecasts or other date ranges. "
            "Choose a suggested question."
        )
    else:
        with closing(_database()) as connection:
            if intent == "customers":
                query = _query(
                    connection,
                    "Customers by region",
                    "SELECT region, COUNT(*) AS customers FROM commerce.customers "
                    "GROUP BY region ORDER BY region LIMIT 24",
                    {},
                )
                result.queries = [query]
                result.chart = DemoChart(kind="bar", x="region", y="customers", unit="count")
                total = sum(int(str(row["customers"])) for row in query.rows)
                result.metric = "customer count"
                result.answer = (
                    f"The synthetic catalog contains {total} customers. "
                    "The table shows their regional distribution."
                )
            elif intent == "products":
                query = _query(
                    connection,
                    "Top products by completed order units",
                    """
SELECT pr.product_name, SUM(i.quantity) AS units
FROM commerce.order_items i JOIN commerce.products pr ON pr.product_id=i.product_id
JOIN commerce.orders o ON o.order_id=i.order_id
WHERE o.status='completed' AND o.order_date >= :start AND o.order_date < :end
GROUP BY pr.product_id,pr.product_name ORDER BY units DESC,pr.product_name LIMIT 10
""".strip(),
                    {"start": "2026-03-01T00:00:00+00:00", "end": "2026-04-01T00:00:00+00:00"},
                )
                result.queries = [query]
                result.chart = DemoChart(kind="bar", x="product_name", y="units", unit="count")
                result.metric = "product units"
                result.answer = (
                    "These are the top synthetic products by completed-order units "
                    "in March 2026, not payment revenue attribution."
                )
            elif intent == "refunds":
                result.metric = "refunded"
                result.queries = [_monthly(connection, "refunded", "2025-01-01T00:00:00+00:00")]
                result.chart = DemoChart(kind="line", x="month", y="value_cents", unit="USD cents")
                result.answer = (
                    "Refund amounts are recognized in the month of the refund payment, "
                    "including refunds for earlier orders."
                )
            else:
                if intent == "regions":
                    sql = f"""
SELECT o.region, SUM({_amount(metric)}) AS value_cents
FROM commerce.payments p JOIN commerce.orders o ON o.order_id=p.order_id
WHERE p.payment_date >= :start AND p.payment_date < :end
GROUP BY o.region ORDER BY value_cents DESC,o.region LIMIT 24
""".strip()
                    result.queries = [
                        _query(
                            connection,
                            "March revenue by region",
                            sql,
                            {
                                "start": "2026-03-01T00:00:00+00:00",
                                "end": "2026-04-01T00:00:00+00:00",
                            },
                        )
                    ]
                    result.chart = DemoChart(
                        kind="bar", x="region", y="value_cents", unit="USD cents"
                    )
                    result.answer = f"March 2026 {metric} revenue by order region is shown below."
                elif intent == "trend":
                    result.queries = [_monthly(connection, metric, "2025-01-01T00:00:00+00:00")]
                    result.chart = DemoChart(
                        kind="line", x="month", y="value_cents", unit="USD cents"
                    )
                    result.answer = (
                        f"The chart shows {len(result.queries[0].rows)} complete calendar months "
                        f"of synthetic {metric} revenue, January 2025 through March 2026."
                    )
                else:
                    monthly = _monthly(connection, metric, "2026-02-01T00:00:00+00:00")
                    regions = _regions(connection, metric)
                    previous = int(str(monthly.rows[0]["value_cents"]))
                    current = int(str(monthly.rows[1]["value_cents"]))
                    delta = current - previous
                    percent = Decimal(delta) * 100 / Decimal(previous) if previous else None
                    largest = regions.rows[0]
                    contribution = int(str(largest["current_cents"])) - int(
                        str(largest["previous_cents"])
                    )
                    result.queries = [monthly, regions]
                    result.chart = DemoChart(
                        kind="bar", x="month", y="value_cents", unit="USD cents"
                    )
                    change = f"{percent:+.2f}%" if percent is not None else "no percentage baseline"
                    result.answer = (
                        f"March {metric} revenue was ${Decimal(current) / 100:,.2f}, "
                        f"versus ${Decimal(previous) / 100:,.2f} in February ({change}). "
                        f"{largest['region']} has the largest decrease: "
                        f"${Decimal(contribution) / 100:,.2f}. "
                        "This decomposes synthetic payments; it is not causal proof."
                    )
            if result.queries:
                result.status = "answered"
    result.elapsed_ms = round((perf_counter() - started) * 1000, 2)
    return result
