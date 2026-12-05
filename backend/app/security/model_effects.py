from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID


class ModelEffectAction(StrEnum):
    ISSUED = "model.question.effect_issued"
    METRIC_ISSUED = "model.metric.effect_issued"


class ModelEffectConflict(Exception):
    def __init__(self) -> None:
        super().__init__("Model effect has already been issued or observed.")


@dataclass(frozen=True)
class ModelEffectReceipt:
    id: UUID
    created_at: datetime
    dispatch_deadline_at: datetime
    scope: Literal["question_text_only"] = "question_text_only"


@dataclass(frozen=True)
class MetricModelEffectReceipt:
    id: UUID
    created_at: datetime
    dispatch_deadline_at: datetime
    metric_consent_id: UUID
    scope: Literal["question_and_single_metric_definition"] = (
        "question_and_single_metric_definition"
    )
