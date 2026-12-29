"""FastAPI application factory."""

from fastapi import FastAPI

from sentinel import health
from sentinel.config import Settings


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    development = settings.environment == "development"

    app = FastAPI(
        title="Sentinel Gate",
        docs_url="/docs" if development else None,
        redoc_url=None,
        openapi_url="/openapi.json" if development else None,
    )
    app.include_router(health.router)
    return app
