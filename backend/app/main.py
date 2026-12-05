import base64
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Protocol
from uuid import uuid4

import structlog
from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import SecretBytes
from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import async_sessionmaker
from starlette.exceptions import HTTPException

from backend.app.api.v1.api_keys import router as api_keys_router
from backend.app.api.v1.auth import AuthResources
from backend.app.api.v1.auth import router as auth_router
from backend.app.api.v1.catalogs import router as catalogs_router
from backend.app.api.v1.intake_requests import IntakeResources
from backend.app.api.v1.intake_requests import router as intake_router
from backend.app.api.v1.organizations import router as organizations_router
from backend.app.api.v1.platform import router
from backend.app.api.v1.questions import router as questions_router
from backend.app.api.v1.semantic_metrics import router as metrics_router
from backend.app.api.v1.showcase import router as showcase_router
from backend.app.api.v1.sources import router as sources_router
from backend.app.connectors.credentials import CredentialEncryptor, DevelopmentKeyManager
from backend.app.core.config import Settings, get_settings
from backend.app.core.database import create_database
from backend.app.middleware.request_context import RequestContextMiddleware
from backend.app.observability.logging import configure_logging
from backend.app.schemas.common import (
    Envelope,
    ErrorDetail,
    ErrorEnvelope,
    HealthData,
    Meta,
)
from backend.app.security.analysis_questions import QuestionEncryptor
from backend.app.security.local_auth import LocalAuthService
from backend.app.security.rate_limits import RedisRateLimiter
from backend.app.security.runtime_role import (
    require_intake_metadata_role,
    require_metadata_only_catalog_role,
    require_question_writer_role,
    require_restricted_auth_role,
)
from backend.app.services.analysis_questions import QuestionWriter
from backend.app.services.analysis_requests import AnalysisRequestRegistry
from backend.app.services.column_policy import ColumnPolicyService
from backend.app.services.health import HealthService
from backend.app.services.intake_inventory import IntakeInventory
from backend.app.services.semantic_metrics import SemanticMetricService
from backend.app.services.source_credentials import SourceCredentialService

logger = structlog.get_logger()


class Readiness(Protocol):
    async def ready(self) -> bool: ...


def error_response(request: Request, status: int, code: str, message: str) -> JSONResponse:
    request_id = getattr(request.state, "request_id", str(uuid4()))
    body = ErrorEnvelope(
        error=ErrorDetail(code=code, message=message), meta=Meta(request_id=request_id)
    )
    return JSONResponse(
        status_code=status,
        content=body.model_dump(),
        headers={"X-Request-ID": request_id, "Cache-Control": "no-store"},
    )


def create_app(settings: Settings | None = None, readiness: Readiness | None = None) -> FastAPI:
    config = settings or get_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        configure_logging(config.log_level)
        if readiness is not None:
            app.state.readiness = readiness
            yield
            return
        engine = create_database(config)
        broker = Redis.from_url(
            config.broker_url.get_secret_value(),
            socket_connect_timeout=config.dependency_timeout_seconds,
            socket_timeout=config.dependency_timeout_seconds,
        )
        app.state.readiness = HealthService(engine, broker, config.dependency_timeout_seconds)
        try:
            if config.local_auth_enabled:
                await require_restricted_auth_role(engine)
                sessions = async_sessionmaker(engine, expire_on_commit=False)
                app.state.auth = AuthResources(
                    config, LocalAuthService(sessions), RedisRateLimiter(broker), sessions
                )
                if config.catalog_metadata_enabled:
                    await require_metadata_only_catalog_role(engine)
                    app.state.catalogs = ColumnPolicyService(sessions)
                if config.semantic_catalog_enabled:
                    await require_metadata_only_catalog_role(engine)
                    app.state.semantic_metrics = SemanticMetricService(sessions)
                if config.question_submission_enabled:
                    await require_question_writer_role(engine)
                    if config.question_wrapping_key is None:
                        raise RuntimeError("Question wrapping key is unavailable")
                    question_keys = DevelopmentKeyManager(
                        {
                            "development-question-v1": SecretBytes(
                                base64.b64decode(
                                    config.question_wrapping_key.get_secret_value(), validate=True
                                )
                            )
                        },
                        "development-question-v1",
                        environment=config.environment,
                    )
                    app.state.question_writer = QuestionWriter(
                        sessions, QuestionEncryptor(CredentialEncryptor(question_keys))
                    )
                if config.intake_registration_enabled:
                    await require_intake_metadata_role(engine)
                    app.state.intake = IntakeResources(
                        AnalysisRequestRegistry(sessions), IntakeInventory(sessions)
                    )
                if config.source_registration_enabled:
                    if config.source_wrapping_key is None:
                        raise RuntimeError("Source wrapping key is unavailable")
                    keys = DevelopmentKeyManager(
                        {
                            "development-v1": SecretBytes(
                                base64.b64decode(
                                    config.source_wrapping_key.get_secret_value(), validate=True
                                )
                            )
                        },
                        "development-v1",
                        environment=config.environment,
                    )
                    app.state.sources = SourceCredentialService(
                        sessions,
                        CredentialEncryptor(keys),
                        allowed_endpoints=frozenset(config.source_allowed_endpoints),
                    )
            yield
        finally:
            await broker.aclose()
            await engine.dispose()

    app = FastAPI(
        title="QueryPilot API",
        version="0.1.0",
        lifespan=lifespan,
        docs_url="/docs" if config.environment != "production" else None,
        redoc_url=None,
        openapi_url="/openapi.json" if config.environment != "production" else None,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=config.cors_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE"]
        if config.local_auth_enabled
        else ["GET", "POST"]
        if config.showcase_enabled
        else ["GET"],
        allow_headers=["Content-Type", "X-Request-ID", "X-CSRF-Token", "Authorization"],
        expose_headers=["X-Request-ID"],
    )
    app.add_middleware(RequestContextMiddleware)
    app.include_router(router)
    app.include_router(auth_router)
    app.include_router(organizations_router)
    app.include_router(api_keys_router)
    app.include_router(sources_router)
    app.include_router(catalogs_router)
    app.include_router(questions_router)
    app.include_router(intake_router)
    app.include_router(metrics_router)
    if config.showcase_enabled:
        app.include_router(showcase_router)

    @app.get("/health/live", response_model=Envelope[HealthData], tags=["health"])
    async def live(request: Request) -> Envelope[HealthData]:
        return Envelope(
            data=HealthData(status="ok"), meta=Meta(request_id=request.state.request_id)
        )

    @app.get(
        "/health/ready",
        response_model=Envelope[HealthData],
        responses={503: {"model": Envelope[HealthData]}},
        tags=["health"],
    )
    async def ready(request: Request) -> JSONResponse:
        service: Readiness = request.app.state.readiness
        is_ready = await service.ready()
        payload: Envelope[HealthData] = Envelope(
            data=HealthData(status="ready" if is_ready else "not_ready"),
            meta=Meta(request_id=request.state.request_id),
        )
        return JSONResponse(status_code=200 if is_ready else 503, content=payload.model_dump())

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, error: HTTPException) -> JSONResponse:
        messages = {404: "Resource not found.", 405: "Method not allowed."}
        response = error_response(
            request,
            error.status_code,
            f"HTTP_{error.status_code}",
            messages.get(error.status_code, "Request rejected."),
        )
        if error.status_code == 429 and error.headers is not None:
            retry = error.headers.get("Retry-After", "")
            if retry.isascii() and retry.isdigit() and 0 < int(retry) <= 86400:
                response.headers["Retry-After"] = retry
        return response

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, error: RequestValidationError) -> JSONResponse:
        return error_response(request, 422, "VALIDATION_ERROR", "Request validation failed.")

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, error: Exception) -> JSONResponse:
        logger.error(
            "unhandled_request_error",
            request_id=getattr(request.state, "request_id", ""),
            error_type=type(error).__name__,
        )
        return error_response(request, 500, "INTERNAL_ERROR", "An unexpected error occurred.")

    return app
