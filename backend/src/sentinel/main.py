"""FastAPI application factory."""

from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager

from fastapi import FastAPI
from starlette.concurrency import run_in_threadpool

from sentinel import health
from sentinel.config import Settings
from sentinel.connectors.registry import build_catalogue
from sentinel.db.config import DatabaseSettings, runtime_credentials
from sentinel.db.database import Database
from sentinel.identity.authentication import TokenAuthenticator
from sentinel.policy.loader import load_active_policy


def _lifespan(settings: Settings) -> Callable[[FastAPI], AbstractAsyncContextManager[None]]:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        # Settings are read and the pool is opened here, at startup, never at import time.
        # Startup fails if the database is unreachable or misconfigured. Migrations are not run.
        # The tool catalogue is fixed by the application (connectors/registry.py). The policy is
        # validated against it and never reloaded: with no valid policy, or one naming tools
        # the catalogue lacks, the backend does not start (fail closed, SPEC §7.1, §15).
        catalogue = build_catalogue(settings.environment)
        app.state.catalogue = catalogue
        app.state.policy = load_active_policy(
            known_tools=catalogue.tool_names(),
            read_only_tools=catalogue.read_only_tool_names(),
        )
        database = Database(DatabaseSettings(), runtime_credentials())
        await run_in_threadpool(database.open)
        app.state.database = database
        app.state.authenticator = TokenAuthenticator(database)
        try:
            yield
        finally:
            await run_in_threadpool(database.close)

    return lifespan


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    development = settings.environment == "development"

    app = FastAPI(
        title="Sentinel Gate",
        docs_url="/docs" if development else None,
        redoc_url=None,
        openapi_url="/openapi.json" if development else None,
        lifespan=_lifespan(settings),
    )
    app.include_router(health.router)
    return app
