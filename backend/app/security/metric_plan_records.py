from enum import StrEnum

from backend.app.security.authorization import AccessDenied


class MetricPlanAction(StrEnum):
    STORED = "analysis.metric_plan.stored"
    READ = "analysis.metric_plan.read"


class MetricPlanUnavailable(AccessDenied):
    def __init__(self) -> None:
        super().__init__("Stored metric plan is unavailable.")


class MetricPlanAlreadyStored(Exception):
    def __init__(self) -> None:
        super().__init__("Metric plan is already stored.")
