import json

from ai_engine.intake.contracts import (
    ClarificationField,
    Classification,
    IntakeOutcome,
    IntakeStatus,
    QuestionClass,
    UsageLedger,
)
from ai_engine.intake.prompts import CLASSIFY_V1
from ai_engine.providers.contracts import StructuredRequest

CLASSIFICATION_OUTPUT_TOKENS = 128


def classification_request(question: str) -> StructuredRequest[Classification]:
    return StructuredRequest(
        schema_name="question_classification",
        output_type=Classification,
        instructions=CLASSIFY_V1,
        input_text=json.dumps({"question": question}, ensure_ascii=False, separators=(",", ":")),
        max_output_tokens=CLASSIFICATION_OUTPUT_TOKENS,
    )


def classification_outcome(
    classification: Classification, *, calls: int, usage: UsageLedger
) -> IntakeOutcome:
    category = classification.question_class
    clarification: tuple[ClarificationField, ...]
    if category == QuestionClass.MUTATION:
        status, clarification = IntakeStatus.REJECTED, ()
    elif category in (QuestionClass.FORECAST, QuestionClass.EXPLORATION):
        status, clarification = IntakeStatus.UNSUPPORTED, ()
    else:
        status = IntakeStatus.CLARIFICATION
        clarification = (
            ClarificationField.QUESTION
            if category == QuestionClass.UNKNOWN
            else ClarificationField.METRIC,
        )
    return IntakeOutcome(
        status=status,
        question_class=category,
        clarification=clarification,
        calls=calls,
        usage=usage,
    )
