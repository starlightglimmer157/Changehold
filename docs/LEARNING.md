# Learning log

Newest batch goes at the top. Each entry covers the concepts, the decisions and what remains weak.

## B0: Foundation

### How a status check travels

1. `useBackendHealth` calls `checkHealth` every 10 seconds.
2. `api/client.ts` fetches `/api/health` with a 5-second timeout.
3. The Vite dev server strips `/api` and forwards the request to the backend.
4. FastAPI runs `health()` and serialises a `HealthResponse`.
5. The frontend checks the body's shape before it shows "connected".

### Concepts

**uv and lockfiles.** `pyproject.toml` states acceptable version ranges. `uv.lock` records exact
versions and hashes. `uv sync --locked` installs those and fails if the two files disagree.
`package-lock.json` and `npm ci` do the same for the frontend.

**`src/` layout.** Code lives in `backend/src/sentinel`. Tests import the installed package, not
whatever happens to be in the current directory, which catches packaging mistakes.

**Application factory.** `create_app(settings)` builds a new app on each call. Tests configure it
directly instead of changing global state.

**pydantic-settings.** Environment variables are parsed into a typed object. A bad value such as
`SENTINEL_ENVIRONMENT=staging` stops startup with an error.

**Fail-closed defaults.** The backend treats an unset environment as `production`, so forgetting a
variable hides `/docs` instead of exposing it. The Compose file is for development and sets
`development` unless `.env` says otherwise. Compose likewise refuses to start without a database password.
The same idea drives the default-deny policy engine in B3.

**Liveness and readiness.** `/health` answers "is the process serving requests?". It says nothing
about the database. A readiness check that does belongs to B12.

**Same-origin proxy and CORS.** Browsers restrict requests to other origins. Proxying `/api` keeps
development same-origin, so the backend grants no cross-origin access.

**Untrusted response data.** TypeScript types vanish at runtime. `checkHealth` therefore accepts
`unknown` and checks the fields. A proxy error page returning 200 will not count as healthy.

**Compose health checks.** `depends_on: service_healthy` delays the backend until `pg_isready`
succeeds. A started container is not necessarily a ready database.

**Named volumes.** `postgres_data` outlives containers. PostgreSQL 18 images expect it mounted at
`/var/lib/postgresql`; older guides show `.../data`.

### Decisions

| Decision | Reason |
|---|---|
| TypeScript 6.0, not 7.x | `typescript-eslint` supports only `<6.1` |
| No CORS middleware | The dev proxy makes it unnecessary |
| Ruff includes `S` rules | Basic security linting at no extra dependency |
| pytest treats warnings as errors | Deprecations surface when they appear |
| ESLint bans `dangerouslySetInnerHTML` | SPEC §3.3 forbids rendering agent HTML |
| GitHub Actions pinned to commit SHAs | A tag can be moved to different code |
| No empty module folders | SPEC §17 advises against them |

### Limitations

- Nothing is authenticated. The only protection is that ports bind to `127.0.0.1`.
- The frontend has no automated tests.
- The only database account is `POSTGRES_USER`, the bootstrap superuser. An application should
  run as a least-privilege role that can use its tables but cannot bypass grants or alter the
  schema. Creating that role is a
  [B1 requirement](ARCHITECTURE.md#requirement-for-b1-separate-database-roles).
- Docker images are pinned by version tag, not by digest.
