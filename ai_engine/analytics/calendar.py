from dataclasses import dataclass
from datetime import UTC, datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError


class CalendarPlanningRejected(ValueError):
    def __init__(self) -> None:
        super().__init__("Unsupported calendar window, reference instant or timezone boundary.")


@dataclass(frozen=True)
class CalendarMonth:
    label: str
    start_utc: datetime
    end_utc: datetime


@dataclass(frozen=True)
class CompleteMonthWindow:
    reference_clock_utc: datetime
    timezone: str
    months: tuple[CalendarMonth, ...]


def _boundary(month_index: int, zone: ZoneInfo) -> tuple[str, datetime]:
    year, month = divmod(month_index, 12)
    month += 1
    wall_clock = datetime(year, month, 1)
    candidates: set[datetime] = set()
    for fold in (0, 1):
        instant = wall_clock.replace(tzinfo=zone, fold=fold).astimezone(UTC)
        if instant.astimezone(zone).replace(tzinfo=None) == wall_clock:
            candidates.add(instant)
    if len(candidates) != 1:
        raise CalendarPlanningRejected()
    return f"{year:04d}-{month:02d}", candidates.pop()


def complete_calendar_months(
    *,
    reference_clock: datetime,
    timezone: str,
    count: int = 6,
) -> CompleteMonthWindow:
    """Explicit local calendar months; never substitute elapsed-day or live-clock guesses."""
    if (
        not isinstance(reference_clock, datetime)
        or reference_clock.utcoffset() is None
        or type(count) is not int
        or not 1 <= count <= 24
        or not isinstance(timezone, str)
        or not 1 <= len(timezone) <= 128
        or not timezone.isascii()
        or (timezone != "UTC" and "/" not in timezone)
        or timezone.startswith(("posix/", "right/"))
    ):
        raise CalendarPlanningRejected()
    try:
        zone = ZoneInfo(timezone)
        reference_utc = reference_clock.astimezone(UTC)
        round_trip = reference_utc.astimezone(reference_clock.tzinfo)
        if (
            round_trip.replace(tzinfo=None) != reference_clock.replace(tzinfo=None)
            or round_trip.utcoffset() != reference_clock.utcoffset()
        ):
            raise CalendarPlanningRejected()
        local_reference = reference_utc.astimezone(zone)
        end_index = local_reference.year * 12 + local_reference.month - 1
        boundaries = tuple(
            _boundary(index, zone) for index in range(end_index - count, end_index + 1)
        )
    except (OverflowError, ValueError, ZoneInfoNotFoundError):
        raise CalendarPlanningRejected() from None
    months = tuple(
        CalendarMonth(boundaries[index][0], boundaries[index][1], boundaries[index + 1][1])
        for index in range(count)
    )
    if any(month.start_utc >= month.end_utc for month in months):
        raise CalendarPlanningRejected()
    return CompleteMonthWindow(reference_utc, timezone, months)
