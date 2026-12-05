from dataclasses import dataclass
from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID


class ModelEffectAction(StrEnum):
    ISSUED = "model.question.effect_issued"


class ModelEffectConflict(Exception):
    def __init__(self) -> None:
        super().__init__("Model effect has already been issued or observed.")


@dataclass(frozen=True)
class ModelEffectReceipt:
    id: UUID
    created_at: datetime
    dispatch_deadline_at: datetime
    scope: Literal["question_text_only"] = "question_text_only"
