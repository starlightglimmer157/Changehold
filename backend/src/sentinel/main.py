"""FastAPI application factory."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from starlette.concurrency import run_in_threadpool

from sentinel import health
from sentinel.config import Settings
from sentinel.db.config import DatabaseSettings, runtime_credentials
from sentinel.db.database import Database
from sentinel.identity.authentication import TokenAuthenticator
from sentinel.policy.loader import load_active_policy


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    # Settings are read and the pool is opened here, at startup, never at import time. Startup
    # fails if the database is unreachable or misconfigured. Migrations are not run.
    # The policy is loaded first and never reloaded: with no valid policy the backend does not
    # start at all (fail closed, SPEC §15). Changing it requires a restart.
    app.state.policy = load_active_policy()
    database = Database(DatabaseSettings(), runtime_credentials())
    await run_in_threadpool(database.open)
    app.state.database = database
    app.state.authenticator = TokenAuthenticator(database)
    try:
        yield
    finally:
        await run_in_threadpool(database.close)


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    development = settings.environment == "development"

    app = FastAPI(
        title="Sentinel Gate",
        docs_url="/docs" if development else None,
        redoc_url=None,
        openapi_url="/openapi.json" if development else None,
        lifespan=_lifespan,
    )
    app.include_router(health.router)
    return app
