# Sentinel Gate

A self-hosted change-control platform for AI agents. The goal: review the change, control the
execution, verify the outcome. See [docs/SPEC.md](docs/SPEC.md) for the full specification.

> **Status: B0 (foundation).** There is a health endpoint, a frontend shell and a PostgreSQL
> container. No authentication, policy, approvals, connectors, audit or MCP support exists yet,
> so Sentinel Gate currently protects nothing. Do not expose it to a network.

## Prerequisites

| Tool | Version | Needed for |
|---|---|---|
| [uv](https://docs.astral.sh/uv/getting-started/installation/) | 0.14.x | Backend (uv installs Python 3.12 if missing) |
| [Node.js](https://nodejs.org/) | 24 LTS | Frontend |
| [Docker](https://docs.docker.com/get-docker/) with Compose v2 | recent | PostgreSQL and the containerised backend |

## Setup

Commands below are PowerShell. On macOS or Linux, use `cp` in place of `Copy-Item`.

```powershell
Copy-Item .env.example .env   # then set POSTGRES_PASSWORD in .env

cd backend
uv sync --locked
cd ..\frontend
npm ci
cd ..
```

Generate a password with `python -c "import secrets; print(secrets.token_hex(24))"`.

## Run with Docker Compose

Starts PostgreSQL and the backend:

```powershell
docker compose up --build --wait
curl.exe http://127.0.0.1:8081/health   # {"status":"ok","service":"sentinel-gate"}
docker compose logs -f backend
docker compose down                     # keeps the database volume
```

Both ports are published on `127.0.0.1` only: the backend on 8081 and PostgreSQL on 5433 (5432
inside the container). Change them with `SENTINEL_API_PORT` and `POSTGRES_PORT`. If you change the
backend port, update `SENTINEL_BACKEND_URL` too. The backend reloads when files in `backend/src`
change. Run `docker compose up --build` again after changing dependencies.

A variable already set in your shell overrides the value in `.env`. If Compose uses an unexpected
port, check `Get-ChildItem Env:POSTGRES_*, Env:SENTINEL_*`, then remove the stale variable or open
a new terminal.

PostgreSQL applies `POSTGRES_PASSWORD` only when it first creates the volume.
`docker compose down --volumes` deletes the volume **and all data in it**.

The backend does not connect to PostgreSQL yet; that starts in B1.

## Run locally

Backend (stop the Compose backend first, as both use port 8081):

```powershell
cd backend
# Use a forward slash: uv reads the backslash in ..\.env as an escape character.
uv run --env-file ../.env uvicorn --factory sentinel.main:create_app --reload --port 8081
```

Frontend, in a second terminal:

```powershell
cd frontend
npm run dev
```

Open <http://localhost:5173>. The header shows whether the backend is reachable. The frontend also
runs without the backend and then reports it as unreachable.

The dev server forwards `/api/*` to `SENTINEL_BACKEND_URL` (default `http://127.0.0.1:8081`).

## Configuration

[.env.example](.env.example) documents every variable. The backend reads `SENTINEL_*` variables
from its environment; it does not load `.env` by itself, hence `--env-file` above. The backend
defaults to `production`, which disables `/docs`. Docker Compose is a development setup and
defaults to `development`.

## Checks

```powershell
# in backend/
uv run ruff check .
uv run ruff format --check .
uv run mypy
uv run pytest

# in frontend/
npm run format:check
npm run lint
npm run typecheck
npm run build

# in the repository root
docker compose config --quiet
```

`uv run ruff format .` and `npm run format` apply formatting. CI runs these checks and starts the
Compose stack; see [.github/workflows/ci.yml](.github/workflows/ci.yml).

## Documentation

- [Specification](docs/SPEC.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Learning log](docs/LEARNING.md)
