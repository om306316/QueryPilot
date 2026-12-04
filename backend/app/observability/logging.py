import logging
import sys
from collections.abc import MutableMapping
from typing import Any

import structlog

SAFE_FIELDS = frozenset(
    {
        "event",
        "level",
        "timestamp",
        "request_id",
        "status_code",
        "duration_ms",
        "dependency",
        "error_type",
        "event_id",
        "job_id",
        "attempt",
        "outcome",
    }
)


class SafeServerErrors(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        if record.exc_info:
            error = record.exc_info[0]
            record.msg = "server_error error_type=%s"
            record.args = (error.__name__ if error is not None else "Unknown",)
            record.exc_info = None
            record.exc_text = None
        return True


def allowlisted_fields(
    logger: object, method_name: str, event_dict: MutableMapping[str, Any]
) -> MutableMapping[str, Any]:
    return {key: value for key, value in event_dict.items() if key in SAFE_FIELDS}


def configure_logging(level: str) -> None:
    logging.basicConfig(format="%(message)s", stream=sys.stdout, level=level, force=True)
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)
    logging.getLogger("uvicorn.error").addFilter(SafeServerErrors())
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            allowlisted_fields,
            structlog.processors.JSONRenderer(),
        ],
        logger_factory=structlog.stdlib.LoggerFactory(),
        wrapper_class=structlog.stdlib.BoundLogger,
        cache_logger_on_first_use=True,
    )
