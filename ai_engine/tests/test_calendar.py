from datetime import UTC, datetime, timedelta, timezone
from decimal import Decimal
from zoneinfo import ZoneInfo

import pytest

from ai_engine.analytics.calendar import CalendarPlanningRejected, complete_calendar_months
from ai_engine.analytics.ledger import LedgerPayment, summarize_payments
from ai_engine.demo.commerce import REFERENCE_CLOCK, generate_commerce


def test_approved_six_complete_month_default_uses_frozen_clock_and_excludes_partial_month() -> None:
    actual = complete_calendar_months(reference_clock=REFERENCE_CLOCK, timezone="UTC")
    assert [month.label for month in actual.months] == [
        "2025-10",
        "2025-11",
        "2025-12",
        "2026-01",
        "2026-02",
        "2026-03",
    ]
    assert actual.months[0].start_utc == datetime(2025, 10, 1, tzinfo=UTC)
    assert actual.months[-1].end_utc == REFERENCE_CLOCK
    mid_month = complete_calendar_months(
        reference_clock=datetime(2026, 4, 17, 15, 23, tzinfo=UTC), timezone="UTC"
    )
    assert mid_month.months == actual.months
    assert all(
        left.end_utc == right.start_utc
        for left, right in zip(actual.months[:-1], actual.months[1:], strict=True)
    )


def test_local_calendar_not_utc_month_controls_the_default_window() -> None:
    west = complete_calendar_months(reference_clock=REFERENCE_CLOCK, timezone="America/Los_Angeles")
    assert [month.label for month in west.months] == [
        "2025-09",
        "2025-10",
        "2025-11",
        "2025-12",
        "2026-01",
        "2026-02",
    ]
    assert west.months[0].start_utc == datetime(2025, 9, 1, 7, tzinfo=UTC)
    assert west.months[-1].end_utc == datetime(2026, 3, 1, 8, tzinfo=UTC)
    same_instant = complete_calendar_months(
        reference_clock=REFERENCE_CLOCK.astimezone(timezone(timedelta(hours=9))),
        timezone="America/Los_Angeles",
    )
    assert same_instant == west


def test_calendar_window_binds_the_complete_demo_ledger_to_independent_monthly_goldens() -> None:
    fixture = generate_commerce()
    events = tuple(
        LedgerPayment(
            row.payment_id, row.order_id, row.payment_date, row.payment_status, row.amount
        )
        for row in fixture.payments
    )
    window = complete_calendar_months(
        reference_clock=fixture.reference_clock, timezone=fixture.timezone
    )
    assert [
        summarize_payments(events, start=month.start_utc, end=month.end_utc).captured_usd
        for month in window.months
    ] == [Decimal(value) for value in ("10500", "12000", "14000", "10000", "10000", "8500")]
    totals = summarize_payments(
        events, start=window.months[0].start_utc, end=window.months[-1].end_utc
    )
    assert (totals.captured_usd, totals.net_revenue_usd, totals.captured_order_count) == (
        Decimal("65000"),
        Decimal("64400"),
        650,
    )


@pytest.mark.parametrize(
    ("reference", "label", "start", "end", "elapsed"),
    [
        (
            datetime(2026, 4, 2, tzinfo=UTC),
            "2026-03",
            datetime(2026, 3, 1, 5, tzinfo=UTC),
            datetime(2026, 4, 1, 4, tzinfo=UTC),
            timedelta(days=30, hours=23),
        ),
        (
            datetime(2026, 12, 2, tzinfo=UTC),
            "2026-11",
            datetime(2026, 11, 1, 4, tzinfo=UTC),
            datetime(2026, 12, 1, 5, tzinfo=UTC),
            timedelta(days=30, hours=1),
        ),
    ],
)
def test_dst_calendar_windows_have_exact_instants_not_fixed_elapsed_days(
    reference: datetime, label: str, start: datetime, end: datetime, elapsed: timedelta
) -> None:
    month = complete_calendar_months(
        reference_clock=reference, timezone="America/New_York", count=1
    ).months[0]
    assert (month.label, month.start_utc, month.end_utc) == (label, start, end)
    assert month.end_utc - month.start_utc == elapsed


def test_leap_month_year_rollover_fractional_offset_and_maximum_window() -> None:
    leap = complete_calendar_months(
        reference_clock=datetime(2024, 3, 15, tzinfo=UTC), timezone="Asia/Kathmandu", count=1
    ).months[0]
    assert leap.label == "2024-02"
    assert leap.start_utc == datetime(2024, 1, 31, 18, 15, tzinfo=UTC)
    assert leap.end_utc == datetime(2024, 2, 29, 18, 15, tzinfo=UTC)
    assert leap.end_utc - leap.start_utc == timedelta(days=29)
    maximum = complete_calendar_months(
        reference_clock=datetime(2026, 1, 15, tzinfo=UTC), timezone="UTC", count=24
    )
    assert len(maximum.months) == 24
    assert maximum.months[0].start_utc == datetime(2024, 1, 1, tzinfo=UTC)
    assert maximum.months[-1].end_utc == datetime(2026, 1, 1, tzinfo=UTC)


@pytest.mark.parametrize(
    ("clock", "zone"),
    [
        (datetime(2014, 9, 15, tzinfo=UTC), "Africa/Cairo"),
        (datetime(2020, 12, 15, tzinfo=UTC), "America/Havana"),
    ],
)
def test_nonexistent_or_repeated_midnight_requires_clarification_not_an_inferred_fold(
    clock: datetime, zone: str
) -> None:
    with pytest.raises(CalendarPlanningRejected):
        complete_calendar_months(reference_clock=clock, timezone=zone, count=1)


@pytest.mark.parametrize(
    "clock",
    [
        datetime(2026, 4, 1),
        datetime.min.replace(tzinfo=timezone(timedelta(hours=1))),
        datetime.max.replace(tzinfo=timezone(-timedelta(hours=1))),
        datetime(1, 1, 15, tzinfo=UTC),
        datetime(2026, 3, 8, 2, 30, tzinfo=ZoneInfo("America/New_York")),
    ],
)
def test_naive_imaginary_or_overflowing_reference_instants_fail_explicitly(clock: datetime) -> None:
    with pytest.raises(CalendarPlanningRejected):
        complete_calendar_months(reference_clock=clock, timezone="UTC")


@pytest.mark.parametrize("count", [True, 0, -1, 25, 1.5, "6", None])
def test_window_counts_are_bounded_and_do_not_accept_boolean_or_coercion(count: object) -> None:
    with pytest.raises(CalendarPlanningRejected):
        complete_calendar_months(
            reference_clock=REFERENCE_CLOCK,
            timezone="UTC",
            count=count,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    "zone",
    [
        "",
        "CST",
        "localtime",
        "posixrules",
        "posix/UTC",
        "right/UTC",
        "../localtime",
        "/etc/passwd",
        "Not/AZone",
        " UTC ",
        "x" * 129,
        None,
    ],
)
def test_timezone_has_no_machine_local_abbreviation_or_missing_data_fallback(zone: object) -> None:
    with pytest.raises(CalendarPlanningRejected) as error:
        complete_calendar_months(
            reference_clock=REFERENCE_CLOCK,
            timezone=zone,  # type: ignore[arg-type]
        )
    assert (
        str(error.value) == "Unsupported calendar window, reference instant or timezone boundary."
    )
