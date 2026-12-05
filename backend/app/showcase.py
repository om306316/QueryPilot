"""Standalone synthetic showcase; no platform/admin routes or external services."""

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from backend.app.api.v1.showcase import router
from backend.app.middleware.request_context import RequestContextMiddleware
from backend.app.schemas.common import ErrorDetail, ErrorEnvelope, Meta

app = FastAPI(title="QueryPilot synthetic showcase", version="0.1.0", redoc_url=None)
app.add_middleware(RequestContextMiddleware)
app.include_router(router)


@app.exception_handler(RequestValidationError)
def invalid_question(request: Request, error: RequestValidationError) -> JSONResponse:
    return JSONResponse(
        status_code=422,
        content=ErrorEnvelope(
            error=ErrorDetail(code="VALIDATION_ERROR", message="Request validation failed."),
            meta=Meta(request_id=request.state.request_id),
        ).model_dump(),
    )
