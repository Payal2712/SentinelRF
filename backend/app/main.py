"""FastAPI application factory, rate limiting, exception handlers, and lifespan management."""

from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from backend.app.api.dependencies import build_container
from backend.app.api.routes import (
    analysis_copies,
    auth,
    dashboard,
    health,
    history,
    quarantine,
    scan,
    system,
)
from backend.app.core.config import Settings, get_settings
from backend.app.core.rate_limit import RateLimiterMiddleware
from backend.app.core.security import QuarantineCryptoError, UnsafePathError
from backend.app.db.repository import (
    DatabaseUnavailableError,
    DuplicateUserError,
    MongoRepository,
    ScanRepositoryProtocol,
)
from backend.app.services.analysis_copy_service import AnalysisCopyNotFoundError
from backend.app.services.ml_service import MLModelUnavailableError
from backend.app.services.quarantine_service import (
    QuarantineAccessError,
    QuarantineNotFoundError,
    QuarantineStateError,
)
from backend.app.services.scan_service import (
    EmptyFileError,
    InvalidScanUrlError,
    PayloadTooLargeError,
    UrlDownloadError,
)


def _register_exception_handlers(app: FastAPI) -> None:
    """Map domain errors to safe, clean JSON HTTP responses without leaking server paths."""

    @app.exception_handler(UnsafePathError)
    async def handle_unsafe_path(_: Request, exc: UnsafePathError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content={"detail": str(exc)})

    @app.exception_handler(EmptyFileError)
    async def handle_empty_file(_: Request, exc: EmptyFileError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content={"detail": str(exc)})

    @app.exception_handler(InvalidScanUrlError)
    async def handle_invalid_scan_url(_: Request, exc: InvalidScanUrlError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_400_BAD_REQUEST, content={"detail": str(exc)})

    @app.exception_handler(UrlDownloadError)
    async def handle_url_download(_: Request, exc: UrlDownloadError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_502_BAD_GATEWAY, content={"detail": str(exc)})

    @app.exception_handler(PayloadTooLargeError)
    async def handle_payload_too_large(_: Request, exc: PayloadTooLargeError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE, content={"detail": str(exc)}
        )

    @app.exception_handler(QuarantineAccessError)
    async def handle_quarantine_access(_: Request, exc: QuarantineAccessError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_403_FORBIDDEN, content={"detail": str(exc)})

    @app.exception_handler(FileNotFoundError)
    async def handle_file_not_found(_: Request, exc: FileNotFoundError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"detail": str(exc)})

    @app.exception_handler(QuarantineNotFoundError)
    async def handle_quarantine_not_found(
        _: Request, exc: QuarantineNotFoundError
    ) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"detail": str(exc)})

    @app.exception_handler(AnalysisCopyNotFoundError)
    async def handle_analysis_copy_not_found(
        _: Request, exc: AnalysisCopyNotFoundError
    ) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_404_NOT_FOUND, content={"detail": str(exc)})

    @app.exception_handler(DuplicateUserError)
    async def handle_duplicate_user(_: Request, exc: DuplicateUserError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_409_CONFLICT, content={"detail": str(exc)})

    @app.exception_handler(QuarantineStateError)
    async def handle_quarantine_state(_: Request, exc: QuarantineStateError) -> JSONResponse:
        return JSONResponse(status_code=status.HTTP_409_CONFLICT, content={"detail": str(exc)})

    @app.exception_handler(QuarantineCryptoError)
    async def handle_quarantine_crypto(_: Request, exc: QuarantineCryptoError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT, content={"detail": str(exc)}
        )

    @app.exception_handler(MLModelUnavailableError)
    async def handle_ml_unavailable(_: Request, exc: MLModelUnavailableError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content={"detail": str(exc)}
        )

    @app.exception_handler(DatabaseUnavailableError)
    async def handle_db_unavailable(_: Request, exc: DatabaseUnavailableError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Database service is currently unavailable."},
        )

    @app.exception_handler(Exception)
    async def handle_unexpected_error(_: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "An unexpected internal server error occurred."},
        )


def create_app(
    settings: Settings | None = None,
    repo: ScanRepositoryProtocol | None = None,
) -> FastAPI:
    """Create and configure the FastAPI application."""
    active_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(fastapi_app: FastAPI):
        container = build_container(settings=active_settings, repo=repo)
        fastapi_app.state.container = container
        yield
        if isinstance(container.repo, MongoRepository):
            container.repo.close()

    fastapi_app = FastAPI(
        title=active_settings.app_name,
        description=(
            "Threat Protection API — AI-Powered Threat Protection System using "
            "Random Forest static analysis, SHA-256 hashing, AES-256-GCM quarantine, "
            "and MongoDB persistence."
        ),
        version="2.0.0",
        debug=False if active_settings.is_production else active_settings.debug,
        lifespan=lifespan,
    )

    fastapi_app.add_middleware(
        RateLimiterMiddleware,
        max_requests_per_minute=active_settings.rate_limit_per_minute,
    )
    # Outermost middleware: intercepts preflight OPTIONS and attaches CORS headers before routes/rate limiter.
    fastapi_app.add_middleware(
        CORSMiddleware,
        allow_origins=active_settings.cors_origins_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "Accept",
            "Origin",
            "X-Requested-With",
        ],
    )

    _register_exception_handlers(fastapi_app)

    api_prefix = "/api"
    fastapi_app.include_router(health.router, prefix=api_prefix)
    fastapi_app.include_router(auth.router, prefix=api_prefix)
    fastapi_app.include_router(scan.router, prefix=api_prefix)
    fastapi_app.include_router(history.router, prefix=api_prefix)
    fastapi_app.include_router(quarantine.router, prefix=api_prefix)
    fastapi_app.include_router(analysis_copies.router, prefix=api_prefix)
    fastapi_app.include_router(dashboard.router, prefix=api_prefix)
    fastapi_app.include_router(system.router, prefix=api_prefix)

    return fastapi_app


app = create_app()
